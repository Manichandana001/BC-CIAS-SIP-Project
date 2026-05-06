from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from py_ecc import optimized_bls12_381 as bls

from .keys import DataOwnerKeyMaterial
from .pairing_utils import (
    HashSuite,
    G1,
    g1_add,
    g1_from_dict,
    g1_mul,
    g1_to_dict,
    g2_from_dict,
    gt_eq,
    gt_mul,
    mod_q,
    pairing,
)
from .setup import PublicParameters
from .signature_utils import verify_signature
from .taggen import TagGenArtifact, TauSignature, prf


def _points_equal(left, right) -> bool:
    return bls.normalize(left) == bls.normalize(right)


@dataclass
class SanitizedArtifact:
    identity: str
    file_name: int
    owner_public_key: dict
    blinded_blocks: list[int]
    sanitized_blocks: list[int]
    sanitizer_sensitive_indices: list[int]
    sanitizer_seed: int
    sigma_prime: list[dict]
    s_star: int
    R: dict
    R2: dict
    tau: TauSignature


def verify_tag_bundle(
    public_params: PublicParameters,
    key_material: DataOwnerKeyMaterial,
    tag_artifact: TagGenArtifact,
) -> bool:
    hashes = HashSuite()
    P = g1_from_dict(public_params.P)
    P_pub = g1_from_dict(public_params.P_pub)
    V_pub = g1_from_dict(public_params.V_pub)
    P2 = g2_from_dict(public_params.Q)
    X = g1_from_dict(key_material.public_key.X)
    Y_prime = g1_from_dict(key_material.public_key.Y_prime)
    R = g1_from_dict(tag_artifact.R)
    R2 = g2_from_dict(tag_artifact.R2)
    Q = g1_from_dict(tag_artifact.Q)

    tau_payload = tag_artifact.tau.payload.encode("utf-8")
    if not verify_signature(
        tag_artifact.tau.public_key_b64,
        tau_payload,
        tag_artifact.tau.signature_b64,
    ):
        return False

    alpha = hashes.h1(tag_artifact.identity, key_material.public_key.Y_prime)
    beta = hashes.h2(tag_artifact.identity, key_material.public_key.X, key_material.public_key.Y_prime)
    alpha_star = hashes.h3(
        tag_artifact.identity,
        key_material.public_key.X,
        key_material.public_key.Y_prime,
        tag_artifact.R,
    )

    left_identity = g1_mul(P, tag_artifact.s_star)
    right_identity = g1_add(
        g1_add(g1_mul(R, alpha_star), g1_mul(X, beta)),
        g1_add(g1_mul(Y_prime, alpha), P_pub),
    )
    if not _points_equal(left_identity, right_identity):
        return False

    expected_Q = g1_mul(V_pub, tag_artifact.r)
    if not _points_equal(Q, expected_Q):
        return False

    if not gt_eq(pairing(P2, Q), pairing(R2, V_pub)):
        return False

    sigma_sum = g1_mul(G1, 0)
    expected_sum = g1_mul(G1, 0)

    for idx, (block, sigma_dict) in enumerate(zip(tag_artifact.blinded_blocks, tag_artifact.sigma), start=1):
        V_i = hashes.H(str(idx), str(tag_artifact.file_name))
        expected_sigma = g1_mul(g1_add(g1_mul(V_pub, block), V_i), tag_artifact.r)
        sigma_point = g1_from_dict(sigma_dict)
        sigma_sum = g1_add(sigma_sum, sigma_point)
        expected_sum = g1_add(expected_sum, g1_add(g1_mul(V_pub, block), V_i))
        if not _points_equal(sigma_point, expected_sigma):
            return False
    return gt_eq(pairing(P2, sigma_sum), pairing(R2, expected_sum))


def sanitize_file(
    public_params: PublicParameters,
    key_material: DataOwnerKeyMaterial,
    tag_artifact: TagGenArtifact,
    sanitizer_seed: int,
    sanitizer_sensitive_indices: list[int] | None = None,
) -> SanitizedArtifact:
    if not verify_tag_bundle(public_params, key_material, tag_artifact):
        raise ValueError("Original CIAS-SIP tag bundle verification failed")

    sensitive = sorted(set(sanitizer_sensitive_indices or []))
    Q = g1_from_dict(tag_artifact.Q)
    sanitized_blocks: list[int] = []
    sigma_prime: list[dict] = []

    for idx, (block, sigma_i_dict) in enumerate(zip(tag_artifact.blinded_blocks, tag_artifact.sigma), start=1):
        sigma_i = g1_from_dict(sigma_i_dict)
        if idx in sensitive:
            gamma_prime = prf(sanitizer_seed, idx, tag_artifact.file_name)
            sanitized_block = mod_q(block + gamma_prime)
            sigma_i = g1_add(sigma_i, g1_mul(Q, mod_q(sanitized_block - block)))
        else:
            sanitized_block = block
        sanitized_blocks.append(sanitized_block)
        sigma_prime.append(g1_to_dict(sigma_i))

    return SanitizedArtifact(
        identity=tag_artifact.identity,
        file_name=tag_artifact.file_name,
        owner_public_key=asdict(key_material.public_key),
        blinded_blocks=tag_artifact.blinded_blocks,
        sanitized_blocks=sanitized_blocks,
        sanitizer_sensitive_indices=sensitive,
        sanitizer_seed=sanitizer_seed,
        sigma_prime=sigma_prime,
        s_star=tag_artifact.s_star,
        R=tag_artifact.R,
        R2=tag_artifact.R2,
        tau=tag_artifact.tau,
    )


def save_sanitized_artifact(path: str | Path, artifact: SanitizedArtifact) -> None:
    Path(path).write_text(json.dumps(asdict(artifact), indent=2), encoding="utf-8")
