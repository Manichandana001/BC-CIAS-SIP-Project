from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .edlit import EDLITBlock, EDLITState, active_blocks
from .pairing_utils import g1_add, g1_from_dict, g1_mul, g1_to_dict, mod_q
from .sanitize import SanitizedArtifact
from .setup import PublicParameters
from .taggen import TagGenArtifact, blind_block, generate_sigma_for_block


@dataclass
class DynamicOperationResult:
    operation: str
    position: int
    request_to_sanitizer: dict
    request_to_csp: dict
    command_to_tpa: dict
    edlit_state: EDLITState


def _active_index(state: EDLITState, position: int) -> int:
    current = active_blocks(state)
    if position < 1 or position > len(current):
        raise ValueError("Invalid active block position")
    return state.blocks.index(current[position - 1])


def _next_slot(state: EDLITState) -> int:
    return max((block.logical_slot for block in state.blocks), default=0) + 1


def _sanitize_if_needed(
    tag_artifact: TagGenArtifact,
    sigma_point,
    blinded_block: int,
    logical_index: int,
    sanitizer_sensitive: bool,
    sanitizer_seed: int,
):
    if not sanitizer_sensitive:
        return blinded_block, sigma_point

    q_point = g1_from_dict(tag_artifact.Q)
    sanitized_block = blind_block(blinded_block, sanitizer_seed, logical_index, tag_artifact.file_name)
    sigma_prime = g1_add(sigma_point, g1_mul(q_point, mod_q(sanitized_block - blinded_block)))
    return sanitized_block, sigma_prime


def insert_block(
    public_params: PublicParameters,
    tag_artifact: TagGenArtifact,
    state: EDLITState,
    after_position: int,
    new_block: int,
    owner_sensitive: bool = False,
    sanitizer_sensitive: bool = False,
    sanitizer_seed: int = 0,
) -> DynamicOperationResult:
    active = active_blocks(state)
    if after_position < 0 or after_position > len(active):
        raise ValueError("Invalid insertion position")

    logical_index = after_position + 1
    blinded_block = (
        blind_block(new_block, tag_artifact.primary_seed, logical_index, tag_artifact.file_name)
        if owner_sensitive
        else new_block
    )
    sigma_star = generate_sigma_for_block(
        public_params,
        tag_artifact.file_name,
        tag_artifact.r,
        logical_index,
        blinded_block,
    )
    sanitized_block, sigma_prime = _sanitize_if_needed(
        tag_artifact,
        sigma_star,
        blinded_block,
        logical_index,
        sanitizer_sensitive,
        sanitizer_seed,
    )

    for block in active[after_position:]:
        block.logical_slot += 1

    new_record = EDLITBlock(
        logical_slot=logical_index,
        version=1,
        active=True,
        blinded_block=blinded_block,
        sanitized_block=sanitized_block,
        sigma_prime=g1_to_dict(sigma_prime),
    )

    insert_at = _active_index(state, after_position) + 1 if after_position else 0
    state.blocks.insert(insert_at, new_record)

    rq = {
        "type": "IS",
        "after": after_position,
        "logical_slot": logical_index,
        "blinded_block": blinded_block,
        "sigma_star": g1_to_dict(sigma_star),
    }
    rq_star = {
        "type": "IS",
        "after": after_position,
        "logical_slot": logical_index,
        "sanitized_block": sanitized_block,
        "sigma_prime": g1_to_dict(sigma_prime),
    }
    cm = {"type": "IS", "after": after_position, "logical_slot": logical_index, "version": 1}
    return DynamicOperationResult("insert", after_position, rq, rq_star, cm, state)


def delete_block(state: EDLITState, position: int) -> DynamicOperationResult:
    record_index = _active_index(state, position)
    block = state.blocks[record_index]
    block.active = False
    block.version = -1

    rq = {"type": "DE", "logical_slot": block.logical_slot}
    cm = {"type": "DE", "logical_slot": block.logical_slot}
    return DynamicOperationResult("delete", position, rq, rq, cm, state)


def modify_block(
    public_params: PublicParameters,
    tag_artifact: TagGenArtifact,
    state: EDLITState,
    position: int,
    new_block: int,
    owner_sensitive: bool = False,
    sanitizer_sensitive: bool = False,
    sanitizer_seed: int = 0,
) -> DynamicOperationResult:
    record_index = _active_index(state, position)
    record = state.blocks[record_index]
    logical_index = record.logical_slot

    blinded_block = (
        blind_block(new_block, tag_artifact.primary_seed, logical_index, tag_artifact.file_name)
        if owner_sensitive
        else new_block
    )
    sigma_star = generate_sigma_for_block(
        public_params,
        tag_artifact.file_name,
        tag_artifact.r,
        logical_index,
        blinded_block,
    )
    sanitized_block, sigma_prime = _sanitize_if_needed(
        tag_artifact,
        sigma_star,
        blinded_block,
        logical_index,
        sanitizer_sensitive,
        sanitizer_seed,
    )

    record.version = record.version + 1 if record.version > 0 else 1
    record.blinded_block = blinded_block
    record.sanitized_block = sanitized_block
    record.sigma_prime = g1_to_dict(sigma_prime)

    rq = {
        "type": "MF",
        "logical_slot": logical_index,
        "blinded_block": blinded_block,
        "sigma_star": g1_to_dict(sigma_star),
    }
    rq_star = {
        "type": "MF",
        "logical_slot": logical_index,
        "sanitized_block": sanitized_block,
        "sigma_prime": g1_to_dict(sigma_prime),
    }
    cm = {"type": "MF", "logical_slot": logical_index, "version": record.version}
    return DynamicOperationResult("modify", position, rq, rq_star, cm, state)


def save_dynamic_result(path: str | Path, result: DynamicOperationResult) -> None:
    Path(path).write_text(json.dumps(asdict(result), indent=2), encoding="utf-8")
