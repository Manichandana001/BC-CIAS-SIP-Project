import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

import boto3

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from ciassip_core.app_flow import build_upload_bundle, save_upload_bundle


BUCKET_NAME = os.environ.get("CIAS_BUCKET_NAME", "bc-cias-sip-storage")
s3 = boto3.client("s3")


def sanitize_lines(lines, sensitive_fields):
    sanitized = []
    lowered = {field.strip().lower() for field in sensitive_fields if field.strip()}
    for line in lines:
        key = line.split(":", 1)[0].strip().lower()
        if key in lowered and ":" in line:
            field_name = line.split(":", 1)[0]
            line = f"{field_name}: ****"
        sanitized.append(line)
    return sanitized


def main():
    if len(sys.argv) < 2:
        print("Sensitive fields not provided")
        sys.exit(1)

    sensitive_fields = [part.strip() for part in sys.argv[1].split(",") if part.strip()]
    output_filename = "sanitized_sample"
    if len(sys.argv) >= 3 and sys.argv[2].strip():
        output_filename = sys.argv[2].strip()
    owner_id = sys.argv[3].strip() if len(sys.argv) >= 4 and sys.argv[3].strip() else "owner_1"
    upload_id = str(uuid.uuid4())[:8]

    sample_path = Path("sample.txt")
    original_lines = sample_path.read_text(encoding="utf-8").splitlines()
    sanitized_text = "\n".join(sanitize_lines(original_lines, sensitive_fields))

    local_text_path = Path(output_filename)
    local_text_path.write_text(sanitized_text, encoding="utf-8")

    bundle = build_upload_bundle(sample_path, owner_id, sensitive_fields)
    bundle["sanitized_preview"] = sanitized_text
    bundle["upload_id"] = upload_id
    bundle["bundle_version"] = 1

    bundle_filename = f"{Path(output_filename).stem}.ciassip.json"
    local_bundle_path = Path(bundle_filename)
    save_upload_bundle(local_bundle_path, bundle)

    s3.put_object(
        Bucket=BUCKET_NAME,
        Key=bundle_filename,
        Body=local_bundle_path.read_bytes(),
        ContentType="application/json",
    )

    manifest = {
        "upload_id": upload_id,
        "s3_key": bundle_filename,
        "hash": hashlib.sha256(local_bundle_path.read_bytes()).hexdigest(),
        "masked_fields": sensitive_fields,
        "owner_id": owner_id,
        "ciassip_file_name": bundle["sanitized_artifact"]["file_name"],
        "sensitive_blocks": bundle["sensitive_blocks"],
        "bundle_path": str(local_bundle_path),
    }

    Path("owner_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print("CIAS-SIP upload successful")
    print("UPLOAD_ID =", upload_id)
    print("S3_KEY =", bundle_filename)
    print("SENSITIVE_BLOCKS =", ",".join(map(str, bundle["sensitive_blocks"])))


if __name__ == "__main__":
    main()
