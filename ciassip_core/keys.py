from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass
from pathlib import Path

from .pairing_utils import G1, HashSuite, curve_order, g1_mul, g1_to_dict, mod_q


@dataclass
class DataOwnerPublicKey:
    identity: str
    X: dict
    Y_prime: dict


@dataclass
class PartialPrivateKey:
    y: int
    Y_prime: dict


@dataclass
class DataOwnerKeyMaterial:
    identity: str
    public_key: DataOwnerPublicKey
    secret_value_x: int
    partial_private_key: PartialPrivateKey
    beta: int


def keygen(identity: str, master_secret: int) -> DataOwnerKeyMaterial:
    hashes = HashSuite()
    x = secrets.randbelow(curve_order - 1) + 1
    y_prime_scalar = secrets.randbelow(curve_order - 1) + 1
    X = g1_mul(G1, x)
    Y_prime = g1_mul(G1, y_prime_scalar)
    y_prime_dict = g1_to_dict(Y_prime)
    alpha = hashes.h1(identity, y_prime_dict)
    beta = hashes.h2(identity, g1_to_dict(X), y_prime_dict)
    partial_private = mod_q(alpha * y_prime_scalar + master_secret)
    return DataOwnerKeyMaterial(
        identity=identity,
        public_key=DataOwnerPublicKey(identity=identity, X=g1_to_dict(X), Y_prime=y_prime_dict),
        secret_value_x=x,
        partial_private_key=PartialPrivateKey(y=partial_private, Y_prime=y_prime_dict),
        beta=beta,
    )


def save_keys(path: str | Path, key_material: DataOwnerKeyMaterial) -> None:
    Path(path).write_text(json.dumps(asdict(key_material), indent=2), encoding="utf-8")
