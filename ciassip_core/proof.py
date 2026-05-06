from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path

from .challenge import ChallengeArtifact
from .pairing_utils import (
    HashSuite,
    G1,
    g1_add,
    g1_from_dict,
    g1_mul,
    g1_to_dict,
    g2_from_dict,
    gt_to_hex,
    mod_q,
    pairing,
)
from .sanitize import SanitizedArtifact
from .setup import PublicParameters


@dataclass
class ProofArtifact:
    identity: str
    file_name: int
    s_star: int
    R: dict
    R2: dict
    Delta: dict
    Psi: str
    s_prime: int


def proof_gen(
    public_params: PublicParameters,
    sanitized: SanitizedArtifact,
    challenge: ChallengeArtifact,
) -> ProofArtifact:
    hashes = HashSuite()
    V_pub = g1_from_dict(public_params.V_pub)
    R2 = g2_from_dict(sanitized.R2)

    psi = secrets.randbelow((1 << 255) - 1) + 1
    delta = g1_mul(G1, 0)
    weighted_message_sum = 0
    for idx in challenge.indices:
        weight = challenge.weights[idx]
        delta = g1_add(delta, g1_mul(g1_from_dict(sanitized.sigma_prime[idx - 1]), weight))
        weighted_message_sum = mod_q(weighted_message_sum + weight * sanitized.sanitized_blocks[idx - 1])

    psi_commitment = pairing(R2, g1_mul(V_pub, psi))
    alpha_prime = hashes.h4(
        json.dumps(
            {
                "identity": sanitized.identity,
                "X": sanitized.owner_public_key["X"],
                "Y_prime": sanitized.owner_public_key["Y_prime"],
                "R": sanitized.R,
                "Delta": g1_to_dict(delta),
                "Psi": gt_to_hex(psi_commitment),
            },
            sort_keys=True,
        )
    )
    s_prime = mod_q(psi + alpha_prime * weighted_message_sum)

    return ProofArtifact(
        identity=sanitized.identity,
        file_name=sanitized.file_name,
        s_star=sanitized.s_star,
        R=sanitized.R,
        R2=sanitized.R2,
        Delta=g1_to_dict(delta),
        Psi=gt_to_hex(psi_commitment),
        s_prime=s_prime,
    )


def save_proof(path: str | Path, proof: ProofArtifact) -> None:
    Path(path).write_text(json.dumps(asdict(proof), indent=2), encoding="utf-8")
