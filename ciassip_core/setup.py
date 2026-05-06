from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path

from .pairing_utils import G1, G2, HashSuite, curve_order, g1_mul, g1_to_dict, g2_to_dict


@dataclass
class PublicParameters:
    curve: str
    q: int
    P: dict
    Q: dict
    P_pub: dict
    V_pub: dict


@dataclass
class SetupArtifact:
    public: PublicParameters
    master_secret: int


def run_setup() -> SetupArtifact:
    hashes = HashSuite()
    master_secret = secrets.randbelow(curve_order - 1) + 1
    p_pub = g1_mul(G1, master_secret)
    v_pub = hashes.H("P_pub", str(g1_to_dict(p_pub)))
    return SetupArtifact(
        public=PublicParameters(
            curve="BLS12-381",
            q=curve_order,
            P=g1_to_dict(G1),
            Q=g2_to_dict(G2),
            P_pub=g1_to_dict(p_pub),
            V_pub=g1_to_dict(v_pub),
        ),
        master_secret=master_secret,
    )


def save_setup(path: str | Path, artifact: SetupArtifact) -> None:
    target = Path(path)
    target.write_text(json.dumps(asdict(artifact), indent=2), encoding="utf-8")
