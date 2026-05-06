from __future__ import annotations

import json

from py_ecc import optimized_bls12_381 as bls

from .challenge import ChallengeArtifact
from .keys import DataOwnerPublicKey
from .pairing_utils import (
    HashSuite,
    G1,
    g1_add,
    g1_from_dict,
    g1_mul,
    g2_from_dict,
    gt_eq,
    gt_mul,
    gt_to_hex,
    pairing,
)
from .proof import ProofArtifact
from .sanitize import SanitizedArtifact
from .setup import PublicParameters


def verify_proof(
    public_params: PublicParameters,
    owner_public_key: DataOwnerPublicKey,
    sanitized: SanitizedArtifact,
    challenge: ChallengeArtifact,
    proof: ProofArtifact,
) -> bool:
    hashes = HashSuite()
    P = g1_from_dict(public_params.P)
    P_pub = g1_from_dict(public_params.P_pub)
    P2 = g2_from_dict(public_params.Q)
    V_pub = g1_from_dict(public_params.V_pub)
    X = g1_from_dict(owner_public_key.X)
    Y_prime = g1_from_dict(owner_public_key.Y_prime)
    R = g1_from_dict(proof.R)
    R2 = g2_from_dict(proof.R2)
    Delta = g1_from_dict(proof.Delta)

    alpha = hashes.h1(sanitized.identity, owner_public_key.Y_prime)
    beta = hashes.h2(sanitized.identity, owner_public_key.X, owner_public_key.Y_prime)
    alpha_star = hashes.h3(
        sanitized.identity,
        owner_public_key.X,
        owner_public_key.Y_prime,
        proof.R,
    )

    if bls.normalize(g1_mul(P, proof.s_star)) != bls.normalize(g1_add(
        g1_add(g1_mul(R, alpha_star), g1_mul(X, beta)),
        g1_add(g1_mul(Y_prime, alpha), P_pub),
    )):
        return False

    alpha_prime = hashes.h4(
        json.dumps(
            {
                "identity": sanitized.identity,
                "X": owner_public_key.X,
                "Y_prime": owner_public_key.Y_prime,
                "R": proof.R,
                "Delta": proof.Delta,
                "Psi": proof.Psi,
            },
            sort_keys=True,
        )
    )

    weighted_v_sum = g1_mul(G1, 0)
    for idx in challenge.indices:
        V_i = hashes.H(str(idx), str(sanitized.file_name))
        weighted_v_sum = g1_add(weighted_v_sum, g1_mul(V_i, challenge.weights[idx]))

    lhs = gt_mul(
        pairing(P2, g1_mul(V_pub, 0)) if False else deserialize_gt(proof.Psi),
        pairing(P2, g1_mul(Delta, alpha_prime)),
    )
    rhs = pairing(
        R2,
        g1_add(g1_mul(V_pub, proof.s_prime), g1_mul(weighted_v_sum, alpha_prime)),
    )
    return gt_eq(lhs, rhs)


def deserialize_gt(serialized: str):
    from py_ecc import optimized_bls12_381 as bls

    coeffs = json.loads(serialized)
    return bls.FQ12(coeffs)
