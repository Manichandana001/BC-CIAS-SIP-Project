from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path

from .keys import DataOwnerKeyMaterial
from .pairing_utils import (
    HashSuite,
    curve_order,
    g1_add,
    g1_from_dict,
    g1_mul,
    g1_to_dict,
    g2_from_dict,
    g2_mul,
    g2_to_dict,
    mod_q,
)
from .setup import PublicParameters
from .signature_utils import generate_sig_keypair, sign_message


DEFAULT_BLOCK_SIZE = 30


def block_bytes_to_scalar(block: bytes) -> int:
    return int.from_bytes(block, "big") % curve_order


def split_file_to_scalars(file_path: str | Path, block_size: int = DEFAULT_BLOCK_SIZE) -> list[int]:
    blocks: list[int] = []
    with Path(file_path).open("rb") as handle:
        while True:
            chunk = handle.read(block_size)
            if not chunk:
                break
            blocks.append(block_bytes_to_scalar(chunk))
    return blocks


def prf(seed: int, block_index: int, file_name: int) -> int:
    hashes = HashSuite()
    return hashes.h4(f"prf:{seed}:{block_index}:{file_name}")


@dataclass
class TauSignature:
    payload: str
    signature_b64: str
    public_key_b64: str


@dataclass
class TagGenArtifact:
    identity: str
    file_name: int
    original_blocks: list[int]
    blinded_blocks: list[int]
    sensitive_indices: list[int]
    primary_seed: int
    r: int
    R: dict
    R2: dict
    Q: dict
    s_star: int
    sigma: list[dict]
    tau: TauSignature


def blind_block(block_value: int, seed: int, block_index: int, file_name: int) -> int:
    return mod_q(block_value + prf(seed, block_index, file_name))


def generate_sigma_for_block(
    public_params: PublicParameters,
    file_name: int,
    r: int,
    block_index: int,
    block_value: int,
):
    hashes = HashSuite()
    v_pub = g1_from_dict(public_params.V_pub)
    V_i = hashes.H(str(block_index), str(file_name))
    return g1_mul(g1_add(g1_mul(v_pub, block_value), V_i), r)


def taggen_for_file(
    file_path: str | Path,
    identity: str,
    public_params: PublicParameters,
    key_material: DataOwnerKeyMaterial,
    sensitive_indices: list[int] | None = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> TagGenArtifact:
    hashes = HashSuite()
    original_blocks = split_file_to_scalars(file_path, block_size=block_size)
    sensitive = sorted(set(sensitive_indices or []))

    file_name = secrets.randbelow(curve_order - 1) + 1
    primary_seed = secrets.randbelow(curve_order - 1) + 1

    blinded_blocks: list[int] = []
    for idx, block in enumerate(original_blocks, start=1):
        if idx in sensitive:
            blinded_blocks.append(blind_block(block, primary_seed, idx, file_name))
        else:
            blinded_blocks.append(block)

    r = secrets.randbelow(curve_order - 1) + 1
    R = g1_mul(g1_from_dict(public_params.P), r)
    R2 = g2_mul(g2_from_dict(public_params.Q), r)
    v_pub = g1_from_dict(public_params.V_pub)
    beta = hashes.h2(identity, key_material.public_key.X, key_material.public_key.Y_prime)
    alpha_star = hashes.h3(identity, key_material.public_key.X, key_material.public_key.Y_prime, g1_to_dict(R))
    s_star = mod_q(alpha_star * r + beta * key_material.secret_value_x + key_material.partial_private_key.y)
    Q = g1_mul(v_pub, r)

    sigma = []
    for idx, blinded_block in enumerate(blinded_blocks, start=1):
        sigma_i = generate_sigma_for_block(public_params, file_name, r, idx, blinded_block)
        sigma.append(g1_to_dict(sigma_i))

    sig_private, sig_public = generate_sig_keypair()
    tau_payload = json.dumps(
        {"file_name": file_name, "identity": identity, "n": len(blinded_blocks)},
        separators=(",", ":"),
        sort_keys=True,
    )
    tau_signature = sign_message(sig_private, tau_payload.encode("utf-8"))

    return TagGenArtifact(
        identity=identity,
        file_name=file_name,
        original_blocks=original_blocks,
        blinded_blocks=blinded_blocks,
        sensitive_indices=sensitive,
        primary_seed=primary_seed,
        r=r,
        R=g1_to_dict(R),
        R2=g2_to_dict(R2),
        Q=g1_to_dict(Q),
        s_star=s_star,
        sigma=sigma,
        tau=TauSignature(payload=tau_payload, signature_b64=tau_signature, public_key_b64=sig_public),
    )


def save_tag_artifact(path: str | Path, artifact: TagGenArtifact) -> None:
    Path(path).write_text(json.dumps(asdict(artifact), indent=2), encoding="utf-8")
