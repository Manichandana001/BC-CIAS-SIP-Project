from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .sanitize import SanitizedArtifact


@dataclass
class EDLITBlock:
    logical_slot: int
    version: int
    active: bool
    blinded_block: int
    sanitized_block: int
    sigma_prime: dict


@dataclass
class EDLITState:
    identity: str
    file_name: int
    blocks: list[EDLITBlock]


def edlit_from_sanitized(sanitized: SanitizedArtifact) -> EDLITState:
    blocks = [
        EDLITBlock(
            logical_slot=index,
            version=1,
            active=True,
            blinded_block=blinded,
            sanitized_block=sanitized_block,
            sigma_prime=sigma_prime,
        )
        for index, (blinded, sanitized_block, sigma_prime) in enumerate(
            zip(sanitized.blinded_blocks, sanitized.sanitized_blocks, sanitized.sigma_prime),
            start=1,
        )
    ]
    return EDLITState(identity=sanitized.identity, file_name=sanitized.file_name, blocks=blocks)


def active_blocks(state: EDLITState) -> list[EDLITBlock]:
    return [block for block in state.blocks if block.active]


def save_edlit(path: str | Path, state: EDLITState) -> None:
    Path(path).write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")
