import hashlib
import json
import os
import sys
from pathlib import Path

import boto3
import requests
from web3 import Web3

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from ciassip_core.app_flow import verify_bundle_artifacts


print("[AUDITOR] Audit client started")

CSP_URL = os.environ.get("CSP_URL", "http://43.205.113.46:5001/audit_hash")
BUCKET_NAME = os.environ.get("CIAS_BUCKET_NAME", "bc-cias-sip-storage")
s3 = boto3.client("s3")

GANACHE_RPC = os.environ.get("GANACHE_RPC", "http://43.205.113.46:8545")
CONTRACT_ADDRESS = os.environ.get("AUDIT_CONTRACT_ADDRESS", "0x1334CcB4bb57fF2eBFD5F1819115c2e866D428DA")
ACCOUNT = os.environ.get("AUDIT_ACCOUNT", "0x861cfce982dd012a69B155d1688295581074Bd92")
PRIVATE_KEY = os.environ.get(
    "AUDIT_PRIVATE_KEY",
    "0x458593113f592744f83179ac729468ffbebf8b72607877968b36af0f34edf1a1",
)

w3 = Web3(Web3.HTTPProvider(GANACHE_RPC))

with open(BASE_DIR / "blockchain" / "build" / "contracts" / "Audit.json", encoding="utf-8") as handle:
    abi = json.load(handle)["abi"]

contract = w3.eth.contract(address=CONTRACT_ADDRESS, abi=abi)


def csp_endpoint_candidates(base_url):
    base = (base_url or "").strip().rstrip("/")
    if not base:
        base = "http://43.205.113.46:5001/audit_hash"
    candidates = [base]
    if base.endswith("/audit_hash"):
        candidates.append(base[:-len("/audit_hash")] + "/challenge")
    elif base.endswith("/challenge"):
        candidates.append(base[:-len("/challenge")] + "/audit_hash")
    else:
        candidates.extend([base + "/audit_hash", base + "/challenge"])

    seen = set()
    ordered = []
    for item in candidates:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def request_csp_proof(filename):
    payload = {"filename": filename}
    last_error = None
    for url in csp_endpoint_candidates(CSP_URL):
        try:
            response = requests.post(url, json=payload, timeout=20)
        except Exception as exc:
            last_error = f"{url} => {exc}"
            continue
        if response.status_code != 200:
            last_error = f"{url} => {response.status_code} {response.text}"
            continue
        try:
            return response.json()
        except Exception:
            last_error = f"{url} => invalid JSON"
    raise RuntimeError(last_error or "CSP unavailable")


def main():
    if len(sys.argv) < 2:
        print("No filename provided")
        return

    filename = sys.argv[1]
    print("[AUDITOR] Selected sanitized CIAS-SIP bundle:", filename)
    print("[AUDITOR] Downloading CIAS-SIP bundle from S3")
    obj = s3.get_object(Bucket=BUCKET_NAME, Key=filename)
    bundle = json.loads(obj["Body"].read().decode("utf-8"))

    print("[AUDITOR] Requesting challenge/proof from CSP")
    csp_payload = request_csp_proof(filename)
    challenge = csp_payload["challenge"]
    proof = csp_payload["proof"]

    verify_ok = verify_bundle_artifacts(bundle, challenge, proof)
    result = "PASS" if verify_ok else "FAIL"
    print("AUDIT RESULT:", result)

    proof_digest = hashlib.sha256(
        json.dumps({"challenge": challenge, "proof": proof}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    print("[AUDITOR] Proof digest:", proof_digest)

    print("[BLOCKCHAIN] Submitting audit result to smart contract")
    try:
        tx = contract.functions.submitAudit(verify_ok, proof_digest).build_transaction(
            {
                "from": ACCOUNT,
                "nonce": w3.eth.get_transaction_count(ACCOUNT),
                "gas": 3000000,
                "gasPrice": w3.to_wei("1", "gwei"),
                "chainId": 1337,
            }
        )
        signed = w3.eth.account.sign_transaction(tx, PRIVATE_KEY)
        tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        print("[BLOCKCHAIN] Audit stored immutably")
        print("Transaction Hash:", tx_hash.hex())
        print("Block Number:", receipt.blockNumber)
    except Exception as exc:
        print("[BLOCKCHAIN ERROR]", str(exc))
        print("[BLOCKCHAIN WARNING] Continuing without on-chain write for this run.")


if __name__ == "__main__":
    main()
