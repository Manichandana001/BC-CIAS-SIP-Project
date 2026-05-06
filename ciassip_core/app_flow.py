from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .challenge import ChallengeArtifact, challenge_gen
from .dynamic_ops import delete_block, insert_block, modify_block
from .edlit import EDLITBlock, EDLITState, active_blocks, edlit_from_sanitized
from .keys import DataOwnerKeyMaterial, DataOwnerPublicKey, PartialPrivateKey, keygen
from .proof import ProofArtifact, proof_gen
from .sanitize import SanitizedArtifact, sanitize_file
from .setup import PublicParameters, SetupArtifact, run_setup, save_setup
from .taggen import DEFAULT_BLOCK_SIZE, TagGenArtifact, TauSignature, block_bytes_to_scalar, taggen_for_file
from .verify import verify_proof


CRYPTO_STATE_DIR = Path(__file__).resolve().parent.parent / "crypto_state"
SETUP_PATH = CRYPTO_STATE_DIR / "system_setup.json"


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _setup_from_json(data: dict) -> SetupArtifact:
    return SetupArtifact(
        public=PublicParameters(**data["public"]),
        master_secret=data["master_secret"],
    )


def _key_material_from_json(data: dict) -> DataOwnerKeyMaterial:
    return DataOwnerKeyMaterial(
        identity=data["identity"],
        public_key=DataOwnerPublicKey(**data["public_key"]),
        secret_value_x=data["secret_value_x"],
        partial_private_key=PartialPrivateKey(**data["partial_private_key"]),
        beta=data["beta"],
    )


def _tau_from_json(data: dict) -> TauSignature:
    return TauSignature(**data)


def _tag_artifact_from_json(data: dict) -> TagGenArtifact:
    return TagGenArtifact(
        identity=data["identity"],
        file_name=data["file_name"],
        original_blocks=data["original_blocks"],
        blinded_blocks=data["blinded_blocks"],
        sensitive_indices=data["sensitive_indices"],
        primary_seed=data["primary_seed"],
        r=data["r"],
        R=data["R"],
        R2=data["R2"],
        Q=data["Q"],
        s_star=data["s_star"],
        sigma=data["sigma"],
        tau=_tau_from_json(data["tau"]),
    )


def _sanitized_from_json(data: dict) -> SanitizedArtifact:
    return SanitizedArtifact(
        identity=data["identity"],
        file_name=data["file_name"],
        owner_public_key=data["owner_public_key"],
        blinded_blocks=data["blinded_blocks"],
        sanitized_blocks=data["sanitized_blocks"],
        sanitizer_sensitive_indices=data["sanitizer_sensitive_indices"],
        sanitizer_seed=data["sanitizer_seed"],
        sigma_prime=data["sigma_prime"],
        s_star=data["s_star"],
        R=data["R"],
        R2=data["R2"],
        tau=_tau_from_json(data["tau"]),
    )


def _challenge_from_json(data: dict) -> ChallengeArtifact:
    weights = {int(k): v for k, v in data["weights"].items()}
    return ChallengeArtifact(
        identity=data["identity"],
        file_name=data["file_name"],
        indices=data["indices"],
        weights=weights,
    )


def _proof_from_json(data: dict) -> ProofArtifact:
    return ProofArtifact(**data)


def _edlit_block_from_json(data: dict) -> EDLITBlock:
    return EDLITBlock(
        logical_slot=data["logical_slot"],
        version=data["version"],
        active=data["active"],
        blinded_block=data["blinded_block"],
        sanitized_block=data["sanitized_block"],
        sigma_prime=data["sigma_prime"],
    )


def _edlit_from_json(data: dict) -> EDLITState:
    return EDLITState(
        identity=data["identity"],
        file_name=data["file_name"],
        blocks=[_edlit_block_from_json(block) for block in data["blocks"]],
    )


def ensure_setup() -> SetupArtifact:
    CRYPTO_STATE_DIR.mkdir(exist_ok=True)
    if not SETUP_PATH.exists():
        artifact = run_setup()
        save_setup(SETUP_PATH, artifact)
        return artifact
    return _setup_from_json(_read_json(SETUP_PATH))


def owner_key_path(identity: str) -> Path:
    return CRYPTO_STATE_DIR / f"{identity}_keys.json"


def ensure_owner_keys(identity: str) -> tuple[SetupArtifact, DataOwnerKeyMaterial]:
    setup = ensure_setup()
    path = owner_key_path(identity)
    if not path.exists():
        key_material = keygen(identity, setup.master_secret)
        _write_json(path, asdict(key_material))
        return setup, key_material
    return setup, _key_material_from_json(_read_json(path))


def detect_sensitive_line_blocks(file_path: str | Path, sensitive_fields: list[str], block_size: int = 30) -> list[int]:
    raw = Path(file_path).read_bytes()
    lines = Path(file_path).read_text(encoding="utf-8").splitlines(keepends=True)
    positions = []
    offset = 0
    lowered = [field.strip().lower() for field in sensitive_fields if field.strip()]
    for line in lines:
        line_start = offset
        offset += len(line.encode("utf-8"))
        line_key = line.split(":", 1)[0].strip().lower()
        if line_key in lowered:
            start_block = line_start // block_size + 1
            end_block = max(line_start, offset - 1) // block_size + 1
            positions.extend(range(start_block, end_block + 1))
    if not positions and raw:
        positions.append(1)
    return sorted(set(positions))


def build_upload_bundle(file_path: str | Path, identity: str, sensitive_fields: list[str]) -> dict:
    setup, owner_keys = ensure_owner_keys(identity)
    sensitive_blocks = detect_sensitive_line_blocks(file_path, sensitive_fields)
    tag_artifact = taggen_for_file(file_path, identity, setup.public, owner_keys, sensitive_blocks)
    sanitized = sanitize_file(
        setup.public,
        owner_keys,
        tag_artifact,
        sanitizer_seed=tag_artifact.primary_seed + 1,
        sanitizer_sensitive_indices=sensitive_blocks,
    )
    edlit_state = edlit_from_sanitized(sanitized)
    return {
        "public_params": asdict(setup.public),
        "owner_public_key": asdict(owner_keys.public_key),
        "tag_artifact": asdict(tag_artifact),
        "sanitized_artifact": asdict(sanitized),
        "edlit_state": asdict(edlit_state),
        "sensitive_fields": sensitive_fields,
        "sensitive_blocks": sensitive_blocks,
    }


def save_upload_bundle(path: str | Path, bundle: dict) -> None:
    _write_json(Path(path), bundle)


def load_upload_bundle(path: str | Path) -> dict:
    return _read_json(Path(path))


def audit_bundle(bundle: dict, challenge_count: int | None = None) -> dict:
    public = PublicParameters(**bundle["public_params"])
    owner_public = DataOwnerPublicKey(**bundle["owner_public_key"])
    sanitized = _sanitized_from_json(bundle["sanitized_artifact"])
    challenge = challenge_gen(sanitized, challenge_count or min(3, len(sanitized.sanitized_blocks)), seed=7)
    proof = proof_gen(public, sanitized, challenge)
    return {
        "challenge": asdict(challenge),
        "proof": asdict(proof),
    }


def verify_bundle_artifacts(bundle: dict, challenge_data: dict, proof_data: dict) -> bool:
    public = PublicParameters(**bundle["public_params"])
    owner_public = DataOwnerPublicKey(**bundle["owner_public_key"])
    sanitized = _sanitized_from_json(bundle["sanitized_artifact"])
    challenge = _challenge_from_json(challenge_data)
    proof = _proof_from_json(proof_data)
    return verify_proof(public, owner_public, sanitized, challenge, proof)


def _state_from_bundle(bundle: dict) -> EDLITState:
    raw = bundle.get("edlit_state")
    if raw:
        return _edlit_from_json(raw)
    sanitized = _sanitized_from_json(bundle["sanitized_artifact"])
    return edlit_from_sanitized(sanitized)


def _sync_bundle_from_state(bundle: dict, state: EDLITState) -> None:
    sanitized = bundle["sanitized_artifact"]
    active = active_blocks(state)
    sanitized["blinded_blocks"] = [block.blinded_block for block in active]
    sanitized["sanitized_blocks"] = [block.sanitized_block for block in active]
    sanitized["sigma_prime"] = [block.sigma_prime for block in active]
    bundle["edlit_state"] = asdict(state)


def scalar_from_text(text: str, block_size: int = DEFAULT_BLOCK_SIZE) -> int:
    payload = (text or "").encode("utf-8")[:block_size]
    return block_bytes_to_scalar(payload.ljust(block_size, b" "))


def bundle_summary(bundle: dict) -> dict:
    state = _state_from_bundle(bundle)
    active = active_blocks(state)
    return {
        "identity": state.identity,
        "file_name": state.file_name,
        "active_block_count": len(active),
        "total_block_count": len(state.blocks),
        "deleted_block_count": len(state.blocks) - len(active),
        "sensitive_fields": bundle.get("sensitive_fields", []),
        "sensitive_blocks": bundle.get("sensitive_blocks", []),
        "bundle_version": bundle.get("bundle_version", 1),
        "operation_count": len(bundle.get("operation_log", [])),
    }


def apply_dynamic_operation(bundle: dict, operation: str, position: int, new_content: str | None = None) -> tuple[dict, dict]:
    public = PublicParameters(**bundle["public_params"])
    tag_artifact = _tag_artifact_from_json(bundle["tag_artifact"])
    state = _state_from_bundle(bundle)
    sensitive_blocks = set(bundle.get("sensitive_blocks", []))
    sanitizer_seed = bundle["sanitized_artifact"]["sanitizer_seed"]
    op = (operation or "").strip().lower()

    if op == "insert":
        if new_content is None:
            raise ValueError("new_content is required for insert")
        logical_index = position + 1
        result = insert_block(
            public,
            tag_artifact,
            state,
            after_position=position,
            new_block=scalar_from_text(new_content),
            owner_sensitive=logical_index in sensitive_blocks,
            sanitizer_sensitive=logical_index in sensitive_blocks,
            sanitizer_seed=sanitizer_seed,
        )
    elif op == "modify":
        if new_content is None:
            raise ValueError("new_content is required for modify")
        result = modify_block(
            public,
            tag_artifact,
            state,
            position=position,
            new_block=scalar_from_text(new_content),
            owner_sensitive=position in sensitive_blocks,
            sanitizer_sensitive=position in sensitive_blocks,
            sanitizer_seed=sanitizer_seed,
        )
    elif op == "delete":
        result = delete_block(state, position)
    else:
        raise ValueError("Unsupported operation")

    _sync_bundle_from_state(bundle, result.edlit_state)
    bundle["bundle_version"] = int(bundle.get("bundle_version", 1)) + 1
    bundle.setdefault("operation_log", []).append(asdict(result))
    return bundle, asdict(result)
