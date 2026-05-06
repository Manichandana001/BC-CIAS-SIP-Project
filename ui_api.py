from flask import Flask, request, jsonify
from flask_cors import CORS
import subprocess
import os
import sys
import json
import hashlib
import uuid
import time
import re
import requests
from pathlib import Path
from datetime import datetime

import boto3

try:
    from web3 import Web3
except Exception:
    Web3 = None

from ciassip_core.app_flow import apply_dynamic_operation, bundle_summary

app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MANIFEST_FILE = os.path.join(BASE_DIR, "audit_manifest.json")
HISTORY_FILE = os.path.join(BASE_DIR, "audit_history.json")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
TOKENS_FILE = os.path.join(BASE_DIR, "token_store.json")
METRICS_FILE = os.path.join(BASE_DIR, "system_metrics.json")
DYNAMIC_HISTORY_FILE = os.path.join(BASE_DIR, "dynamic_history.json")
BUCKET_NAME = os.environ.get("CIAS_BUCKET_NAME", "bc-cias-sip-storage")


def normalize_csp_url(raw_url):
    candidate = (raw_url or "").strip()
    if not candidate:
        candidate = "http://43.205.113.46:5001/audit_hash"
    if candidate.endswith("/"):
        candidate = candidate[:-1]
    if candidate.endswith("/challenge"):
        candidate = candidate[:-len("/challenge")] + "/audit_hash"
    return candidate


CSP_URL = normalize_csp_url(os.environ.get("CSP_URL", "http://43.205.113.46:5001/audit_hash"))
JWT_TTL_SECONDS = int(os.environ.get("JWT_TTL_SECONDS", "1800"))


def load_json(path, fallback):
    if not os.path.exists(path):
        return fallback
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return fallback


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_s3_client():
    return boto3.client("s3")


def get_bundle(filename):
    obj = get_s3_client().get_object(Bucket=BUCKET_NAME, Key=filename)
    return json.loads(obj["Body"].read().decode("utf-8"))


def put_bundle(filename, bundle):
    payload = json.dumps(bundle, indent=2).encode("utf-8")
    get_s3_client().put_object(
        Bucket=BUCKET_NAME,
        Key=filename,
        Body=payload,
        ContentType="application/json",
    )
    return hashlib.sha256(payload).hexdigest()


def update_manifest_record(filename, **updates):
    manifest = load_json(MANIFEST_FILE, [])
    updated = False
    for row in manifest:
        if isinstance(row, dict) and row.get("filename") == filename:
            row.update(updates)
            updated = True
    if updated:
        save_json(MANIFEST_FILE, manifest)
    return updated


def init_metrics():
    if not os.path.exists(METRICS_FILE):
        save_json(METRICS_FILE, [])


def init_dynamic_history():
    if not os.path.exists(DYNAMIC_HISTORY_FILE):
        save_json(DYNAMIC_HISTORY_FILE, [])


def record_metric(name, started_at, extra=None):
    init_metrics()
    metrics = load_json(METRICS_FILE, [])
    metrics.append(
        {
            "name": name,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "duration_ms": round((time.perf_counter() - started_at) * 1000, 3),
            **(extra or {}),
        }
    )
    save_json(METRICS_FILE, metrics)


def blockchain_client():
    if Web3 is None:
        raise RuntimeError("web3 is not installed")

    rpc = os.environ.get("GANACHE_RPC", "http://43.205.113.46:8545")
    contract_address = os.environ.get("AUDIT_CONTRACT_ADDRESS")
    if not contract_address:
        raise RuntimeError("AUDIT_CONTRACT_ADDRESS is not configured")

    abi_path = Path(BASE_DIR) / "blockchain" / "build" / "contracts" / "Audit.json"
    abi = json.loads(abi_path.read_text(encoding="utf-8"))["abi"]
    w3 = Web3(Web3.HTTPProvider(rpc))
    contract = w3.eth.contract(address=contract_address, abi=abi)
    return w3, contract


def hash_password(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def safe_id(value, fallback):
    clean = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in (value or "").strip())
    return clean or fallback

# -------------------------
# Initialize manifest
# -------------------------
def init_manifest():
    if not os.path.exists(MANIFEST_FILE):
        with open(MANIFEST_FILE, "w") as f:
            json.dump([], f)


def init_history():
    if not os.path.exists(HISTORY_FILE):
        save_json(HISTORY_FILE, [])


def init_users():
    if not os.path.exists(USERS_FILE):
        save_json(USERS_FILE, [])


def init_tokens():
    if not os.path.exists(TOKENS_FILE):
        save_json(TOKENS_FILE, {})


# -------------------------
# Auth routes
# -------------------------
@app.route("/api/signup", methods=["POST"])
def signup():
    init_users()
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    username = (data.get("username") or email).strip().lower()
    password = data.get("password") or ""
    role = (data.get("role") or "").strip().lower()

    if role not in ("owner", "auditor", "admin"):
        return jsonify({"error": "Role must be owner, auditor, or admin"}), 400
    if not email or "@" not in email:
        return jsonify({"error": "Valid email is required"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    users = load_json(USERS_FILE, [])
    if any((u.get("email") or "").lower() == email for u in users):
        return jsonify({"error": "Email already registered"}), 409

    base = safe_id(username.split("@", 1)[0], f"{role}_user")[:24]
    user_id = f"{role}_{base}"
    ids = {u.get("user_id") for u in users}
    if user_id in ids:
        user_id = f"{role}_{base}_{uuid.uuid4().hex[:6]}"

    row = {
        "user_id": user_id,
        "username": username,
        "email": email,
        "role": role,
        "password_hash": hash_password(password),
        "active": True,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    users.append(row)
    save_json(USERS_FILE, users)

    return jsonify(
        {
            "message": "Signup successful. You can now log in.",
            "user": {"user_id": user_id, "role": role, "email": email, "username": username}
        }
    ), 201


@app.route("/api/login", methods=["POST"])
def login():
    init_users()
    init_tokens()
    data = request.get_json(silent=True) or {}
    identifier = (data.get("username") or data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required"}), 400

    users = load_json(USERS_FILE, [])
    user = next(
        (
            u for u in users
            if (u.get("email") or "").lower() == identifier
            or (u.get("username") or "").lower() == identifier
        ),
        None
    )
    if not user or user.get("password_hash") != hash_password(password):
        return jsonify({"error": "Invalid email/username or password"}), 401
    if user.get("active") is False:
        return jsonify({"error": "Account deactivated"}), 403

    token = uuid.uuid4().hex
    expires_in = JWT_TTL_SECONDS
    token_store = load_json(TOKENS_FILE, {})
    token_store[token] = {
        "user_id": user["user_id"],
        "role": user["role"],
        "email": user["email"],
        "exp": int(time.time()) + expires_in
    }
    save_json(TOKENS_FILE, token_store)

    return jsonify(
        {
            "token": token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "user": {
                "user_id": user["user_id"],
                "role": user["role"],
                "email": user["email"],
                "username": user.get("username")
            }
        }
    ), 200


@app.route("/api/logout", methods=["POST"])
def logout():
    init_tokens()
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.split(" ", 1)[1].strip()
        token_store = load_json(TOKENS_FILE, {})
        if token in token_store:
            del token_store[token]
            save_json(TOKENS_FILE, token_store)
    return jsonify({"message": "Logged out"}), 200

# -------------------------
# Upload + Sanitization
# -------------------------
@app.route("/api/upload", methods=["POST"])
def upload_file():
    started_at = time.perf_counter()
    try:
        print("\n[KGC] System parameters assumed initialized (prototype abstraction)")

        if "file" not in request.files:
            return jsonify({"error": "No file provided"}), 400

        file = request.files["file"]
        sensitive_fields = request.form.get("sensitive_fields")
        owner_id = request.headers.get("X-User-Id", "owner_1") or "owner_1"

        if file.filename == "":
            return jsonify({"error": "Empty filename"}), 400

        if not sensitive_fields:
            return jsonify({"error": "No sensitive fields provided"}), 400

        fields = [f.strip() for f in sensitive_fields.split(",") if f.strip()]

        # Data Owner step
        print("[DO] File received from Data Owner")
        print("[DO] Audit tags (sigma) will be generated after sanitization")

        data_owner_dir = os.path.join(BASE_DIR, "data_owner")
        os.makedirs(data_owner_dir, exist_ok=True)

        original_filename = file.filename
        file_path = os.path.join(data_owner_dir, "sample.txt")
        file.save(file_path)

        # Sanitization
        print("[SANITIZER] Sensitive fields identified:", fields)
        print("[SANITIZER] Blinding sensitive data (F -> F*)")

        timestamp_token = datetime.now().strftime("%Y%m%d_%H%M%S")
        sanitized_filename = f"sanitized_{safe_id(owner_id, 'owner')}_{timestamp_token}_{uuid.uuid4().hex[:6]}.txt"

        proc = subprocess.run(
            [sys.executable, "sanitize_and_upload.py", ",".join(fields), sanitized_filename, owner_id],
            cwd=data_owner_dir,
            capture_output=True,
            text=True
        )

        if proc.returncode != 0:
            return jsonify({
                "error": "Sanitization failed",
                "stdout": proc.stdout,
                "stderr": proc.stderr
            }), 500

        print("[SANITIZER] Retagging completed on blinded file F*")

        # Register file for auditor
        init_manifest()
        with open(MANIFEST_FILE, "r") as f:
            manifest = json.load(f)

        owner_manifest = load_json(os.path.join(data_owner_dir, "owner_manifest.json"), {})
        manifest.append({
            "filename": owner_manifest.get("s3_key") or sanitized_filename,
            "original_name": original_filename,
            "uploaded_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "owner_id": owner_id,
            "version_id": owner_manifest.get("upload_id"),
            "content_hash": owner_manifest.get("hash")
        })

        with open(MANIFEST_FILE, "w") as f:
            json.dump(manifest, f, indent=2)

        print("[SYSTEM] Blinded file F* registered for auditing")
        record_metric(
            "upload",
            started_at,
            {
                "filename": owner_manifest.get("s3_key") or sanitized_filename,
                "owner_id": owner_id,
                "sensitive_field_count": len(fields),
            },
        )

        return jsonify({
            "message": "Blinded file F* uploaded and registered successfully"
        }), 200

    except Exception as e:
        record_metric("upload_failed", started_at, {"error": str(e)})
        return jsonify({"error": str(e)}), 500

# -------------------------
# List files for auditor
# -------------------------
@app.route("/api/list_files", methods=["GET"])
def list_files():
    init_manifest()
    manifest = load_json(MANIFEST_FILE, [])
    normalized = []
    for item in manifest:
        if isinstance(item, str):
            normalized.append(
                {
                    "filename": item,
                    "owner_id": "owner_1",
                    "uploaded_at": None,
                    "original_name": None
                }
            )
            continue
        if isinstance(item, dict):
            filename = item.get("filename")
            if not filename:
                continue
            normalized.append(
                {
                    "filename": filename,
                    "owner_id": item.get("owner_id", "owner_1"),
                    "uploaded_at": item.get("uploaded_at"),
                    "original_name": item.get("original_name"),
                    "version_id": item.get("version_id"),
                    "content_hash": item.get("content_hash")
                }
            )

    # Deduplicate by filename and keep most recent appearance in manifest.
    dedup = {}
    for row in reversed(normalized):
        if row["filename"] not in dedup:
            dedup[row["filename"]] = row
    rows = list(reversed(list(dedup.values())))
    return jsonify(rows), 200


@app.route("/api/audit_history", methods=["GET"])
def audit_history():
    init_history()
    return jsonify(load_json(HISTORY_FILE, [])), 200


@app.route("/api/dynamic_history", methods=["GET"])
def dynamic_history():
    init_dynamic_history()
    return jsonify(load_json(DYNAMIC_HISTORY_FILE, [])), 200


@app.route("/api/system_metrics", methods=["GET"])
def system_metrics():
    init_metrics()
    rows = load_json(METRICS_FILE, [])
    return jsonify(rows), 200


@app.route("/api/project_status", methods=["GET"])
def project_status():
    init_manifest()
    init_history()
    init_dynamic_history()
    init_metrics()

    try:
        resp = requests.get(CSP_URL, timeout=2)
        csp_reachable = resp.status_code in (200, 400, 405)
    except Exception:
        csp_reachable = False

    return jsonify(
        {
            "bucket_name": BUCKET_NAME,
            "csp_url": CSP_URL,
            "csp_reachable": csp_reachable,
            "files_registered": len(load_json(MANIFEST_FILE, [])),
            "audit_runs": len(load_json(HISTORY_FILE, [])),
            "dynamic_operations": len(load_json(DYNAMIC_HISTORY_FILE, [])),
            "metric_samples": len(load_json(METRICS_FILE, [])),
            "blockchain_rpc": os.environ.get("GANACHE_RPC"),
            "contract_address": os.environ.get("AUDIT_CONTRACT_ADDRESS"),
        }
    ), 200


@app.route("/api/blockchain_history", methods=["GET"])
def blockchain_history():
    try:
        w3, contract = blockchain_client()
        count = contract.functions.getCount().call()
        rows = []
        for index in range(count):
            auditor, result, timestamp, proof = contract.functions.getAudit(index).call()
            rows.append(
                {
                    "index": index,
                    "auditor": auditor,
                    "result": "PASS" if result else "FAIL",
                    "timestamp": int(timestamp),
                    "proof_digest": proof,
                }
            )
        return jsonify({"count": count, "network_connected": w3.is_connected(), "records": rows}), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/csp_health", methods=["GET"])
def csp_health():
    try:
        resp = requests.get(CSP_URL, timeout=2)
        healthy = resp.status_code in (200, 400, 405)
    except Exception:
        healthy = False

    return jsonify({
        "csp_url": CSP_URL,
        "status": "reachable" if healthy else "unreachable"
    }), 200


@app.route("/api/file_details", methods=["GET"])
def file_details():
    filename = (request.args.get("filename") or "").strip()
    if not filename:
        return jsonify({"error": "filename is required"}), 400

    try:
        bundle = get_bundle(filename)
        manifest = next(
            (
                row for row in load_json(MANIFEST_FILE, [])
                if isinstance(row, dict) and row.get("filename") == filename
            ),
            None,
        )
        return jsonify(
            {
                "manifest": manifest,
                "summary": bundle_summary(bundle),
                "bundle_version": bundle.get("bundle_version", 1),
                "operation_log": bundle.get("operation_log", []),
                "sensitive_blocks": bundle.get("sensitive_blocks", []),
                "sensitive_fields": bundle.get("sensitive_fields", []),
            }
        ), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

# -------------------------
# Run audit
# -------------------------
@app.route("/api/run_audit", methods=["POST"])
def run_audit():
    started_at = time.perf_counter()
    try:
        data = request.get_json()
        filename = data.get("filename")

        if not filename:
            return jsonify({"error": "Filename missing"}), 400

        print("\n[AUDIT] Audit challenge initiated for blinded file F*")
        print("[CSP] Requested to generate audit proof (sigma)")

        auditor_dir = os.path.join(BASE_DIR, "auditor")
        child_env = os.environ.copy()
        child_env["CSP_URL"] = CSP_URL

        proc = subprocess.run(
            [sys.executable, "audit_client.py", filename],
            cwd=auditor_dir,
            capture_output=True,
            text=True,
            env=child_env
        )

        print(proc.stdout)
        if proc.stderr:
            print("[AUDITOR STDERR]", proc.stderr)

        if proc.returncode != 0:
            return jsonify({
                "error": "Audit failed",
                "stdout": proc.stdout,
                "stderr": proc.stderr
            }), 500

        init_history()
        history = load_json(HISTORY_FILE, [])
        result_match = re.search(r"AUDIT RESULT:\s*(PASS|FAIL)", proc.stdout or "")
        row = {
            "filename": filename,
            "result": result_match.group(1) if result_match else "UNKNOWN",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "proof_digest": re.search(r"Proof digest:\s*([0-9a-f]{64})", proc.stdout or "", re.IGNORECASE).group(1)
            if re.search(r"Proof digest:\s*([0-9a-f]{64})", proc.stdout or "", re.IGNORECASE)
            else None,
            "tx_hash": re.search(r"Transaction Hash:\s*((?:0x)?[0-9a-fA-F]+)", proc.stdout or "").group(1)
            if re.search(r"Transaction Hash:\s*((?:0x)?[0-9a-fA-F]+)", proc.stdout or "")
            else None,
            "block_number": int(re.search(r"Block Number:\s*(\d+)", proc.stdout or "").group(1))
            if re.search(r"Block Number:\s*(\d+)", proc.stdout or "")
            else None
        }
        history.append(row)
        save_json(HISTORY_FILE, history)
        record_metric(
            "audit",
            started_at,
            {
                "filename": filename,
                "result": row["result"],
                "tx_hash": row["tx_hash"],
                "block_number": row["block_number"],
            },
        )

        print("[BLOCKCHAIN] Audit result recorded on blockchain")

        return jsonify({"output": proc.stdout}), 200

    except Exception as e:
        record_metric("audit_failed", started_at, {"error": str(e)})
        return jsonify({"error": str(e)}), 500


@app.route("/api/dynamic_operation", methods=["POST"])
def dynamic_operation():
    started_at = time.perf_counter()
    try:
        data = request.get_json(silent=True) or {}
        filename = (data.get("filename") or "").strip()
        operation = (data.get("operation") or "").strip().lower()
        position = int(data.get("position", 0))
        new_content = data.get("new_content")

        if not filename:
            return jsonify({"error": "filename is required"}), 400
        if operation not in {"insert", "modify", "delete"}:
            return jsonify({"error": "operation must be insert, modify, or delete"}), 400

        bundle = get_bundle(filename)
        bundle, result = apply_dynamic_operation(bundle, operation, position, new_content)
        content_hash = put_bundle(filename, bundle)
        update_manifest_record(
            filename,
            content_hash=content_hash,
            uploaded_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )

        init_dynamic_history()
        rows = load_json(DYNAMIC_HISTORY_FILE, [])
        history_row = {
            "filename": filename,
            "operation": operation,
            "position": position,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "bundle_version": bundle.get("bundle_version", 1),
            "request_to_sanitizer": result["request_to_sanitizer"],
            "request_to_csp": result["request_to_csp"],
            "command_to_tpa": result["command_to_tpa"],
        }
        rows.append(history_row)
        save_json(DYNAMIC_HISTORY_FILE, rows)
        record_metric(
            "dynamic_operation",
            started_at,
            {
                "filename": filename,
                "operation": operation,
                "position": position,
                "bundle_version": bundle.get("bundle_version", 1),
            },
        )

        return jsonify(
            {
                "message": "Dynamic operation applied successfully",
                "filename": filename,
                "operation": operation,
                "summary": bundle_summary(bundle),
                "history": history_row,
            }
        ), 200
    except Exception as exc:
        record_metric("dynamic_operation_failed", started_at, {"error": str(exc)})
        return jsonify({"error": str(exc)}), 500


if __name__ == "__main__":
    print(f"[CONFIG] CSP_URL = {CSP_URL}")
    app.run(host="0.0.0.0", port=5002)
