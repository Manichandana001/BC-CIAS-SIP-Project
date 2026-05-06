from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from py_ecc import optimized_bls12_381 as bls


curve_order = bls.curve_order
G1 = bls.G1
G2 = bls.G2
Z1 = bls.Z1
Z2 = bls.Z2


def mod_q(value: int) -> int:
    return value % curve_order


def int_from_hash(*parts: Any) -> int:
    h = hashlib.sha256()
    for part in parts:
        if isinstance(part, bytes):
            h.update(part)
        else:
            h.update(str(part).encode("utf-8"))
        h.update(b"|")
    return int.from_bytes(h.digest(), "big") % curve_order


def g1_mul(point, scalar: int):
    return bls.multiply(point, mod_q(scalar))


def g1_add(left, right):
    return bls.add(left, right)


def g1_neg(point):
    return bls.neg(point)


def g1_sub(left, right):
    return bls.add(left, bls.neg(right))


def pairing(g2_point, g1_point):
    return bls.final_exponentiate(bls.pairing(g2_point, g1_point))


def fq_to_int(value) -> int:
    return int(getattr(value, "n", value))


def g1_to_dict(point) -> dict[str, int | None]:
    if point == Z1:
        return {"x": 0, "y": 0, "z": 0}
    x, y, z = point
    return {"x": fq_to_int(x), "y": fq_to_int(y), "z": fq_to_int(z)}


def g2_to_dict(point) -> dict[str, list[int]]:
    x, y, z = point
    return {
        "x": [int(v) for v in x.coeffs],
        "y": [int(v) for v in y.coeffs],
        "z": [int(v) for v in z.coeffs],
    }


def gt_to_hex(value) -> str:
    coeffs = [int(getattr(v, "n", v)) for v in value.coeffs]
    return json.dumps(coeffs, separators=(",", ":"))


def g1_from_dict(data: dict[str, int]):
    return (bls.FQ(data["x"]), bls.FQ(data["y"]), bls.FQ(data["z"]))


def g2_mul(point, scalar: int):
    return bls.multiply(point, mod_q(scalar))


def g2_from_dict(data: dict[str, list[int]]):
    return (
        bls.FQ2(tuple(data["x"])),
        bls.FQ2(tuple(data["y"])),
        bls.FQ2(tuple(data["z"])),
    )


def gt_mul(left, right):
    return left * right


def gt_eq(left, right) -> bool:
    return left == right


@dataclass
class HashSuite:
    """Hash functions modeled after the paper notation h1..h4,H."""

    def h1(self, identity: str, y_prime: dict[str, int | None]) -> int:
        return int_from_hash("h1", identity, json.dumps(y_prime, sort_keys=True))

    def h2(self, identity: str, x_pub: dict[str, int | None], y_pub: dict[str, int | None]) -> int:
        return int_from_hash(
            "h2",
            identity,
            json.dumps(x_pub, sort_keys=True),
            json.dumps(y_pub, sort_keys=True),
        )

    def h3(self, identity: str, x_pub: dict[str, int | None], y_pub: dict[str, int | None], r_point: dict[str, int | None]) -> int:
        return int_from_hash(
            "h3",
            identity,
            json.dumps(x_pub, sort_keys=True),
            json.dumps(y_pub, sort_keys=True),
            json.dumps(r_point, sort_keys=True),
        )

    def h4(self, challenge_repr: str) -> int:
        return int_from_hash("h4", challenge_repr)

    def H(self, namespace: str, value: str):
        scalar = int_from_hash("H", namespace, value)
        return g1_mul(G1, scalar or 1)
