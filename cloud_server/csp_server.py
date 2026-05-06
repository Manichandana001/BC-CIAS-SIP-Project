import json
import os
import sys
from pathlib import Path

import boto3
from flask import Flask, jsonify, request

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from ciassip_core.app_flow import audit_bundle


app = Flask(__name__)

BUCKET_NAME = os.environ.get("CIAS_BUCKET_NAME", "bc-cias-sip-storage")
s3 = boto3.client("s3")


@app.route("/audit_hash", methods=["POST"])
def audit_hash():
    data = request.get_json(silent=True) or {}
    filename = data.get("filename") or data.get("file_name") or data.get("s3_key") or data.get("key")

    if not filename:
        return jsonify({"error": "Filename missing"}), 400

    try:
        obj = s3.get_object(Bucket=BUCKET_NAME, Key=filename)
        bundle = json.loads(obj["Body"].read().decode("utf-8"))
        audit_payload = audit_bundle(bundle)
        print("[CSP] Generated CIAS-SIP proof for", filename)
        return jsonify(audit_payload), 200
    except Exception as exc:
        print("[CSP ERROR]", exc)
        return jsonify({"error": str(exc)}), 500


@app.route("/challenge", methods=["POST"])
def challenge():
    return audit_hash()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001)
