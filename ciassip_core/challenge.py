from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass
from pathlib import Path

from .pairing_utils import HashSuite, curve_order
from .sanitize import SanitizedArtifact


@dataclass
class ChallengeArtifact:
    identity: str
    file_name: int
    indices: list[int]
    weights: dict[int, int]


def challenge_gen(
    sanitized: SanitizedArtifact,
    challenge_count: int,
    seed: int | None = None,
) -> ChallengeArtifact:
    total_blocks = len(sanitized.sanitized_blocks)
    if challenge_count <= 0 or challenge_count > total_blocks:
        raise ValueError("Invalid challenge count")

    rng = random.Random(seed)
    indices = sorted(rng.sample(range(1, total_blocks + 1), challenge_count))
    weights = {
        idx: rng.randrange(1, curve_order)
        for idx in indices
    }
    return ChallengeArtifact(
        identity=sanitized.identity,
        file_name=sanitized.file_name,
        indices=indices,
        weights=weights,
    )


def save_challenge(path: str | Path, challenge: ChallengeArtifact) -> None:
    Path(path).write_text(json.dumps(asdict(challenge), indent=2), encoding="utf-8")
