from __future__ import annotations

from pathlib import Path

from .dynamic_ops import delete_block, insert_block, modify_block, save_dynamic_result
from .edlit import edlit_from_sanitized, save_edlit
from .challenge import challenge_gen, save_challenge
from .keys import keygen, save_keys
from .proof import proof_gen, save_proof
from .sanitize import sanitize_file, save_sanitized_artifact
from .setup import run_setup, save_setup
from .taggen import save_tag_artifact, taggen_for_file
from .verify import verify_proof


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "crypto_state"
    out_dir.mkdir(exist_ok=True)

    artifact = run_setup()
    save_setup(out_dir / "system_setup.json", artifact)

    owner_keys = keygen("owner_1", artifact.master_secret)
    save_keys(out_dir / "owner_1_keys.json", owner_keys)

    sample_file = Path(__file__).resolve().parent.parent / "data_owner" / "sample.txt"
    if sample_file.exists():
        tag_artifact = taggen_for_file(
            sample_file,
            "owner_1",
            artifact.public,
            owner_keys,
            sensitive_indices=[1],
        )
        save_tag_artifact(out_dir / "owner_1_sample_tags.json", tag_artifact)
        sanitized = sanitize_file(
            artifact.public,
            owner_keys,
            tag_artifact,
            sanitizer_seed=987654321,
            sanitizer_sensitive_indices=[2, 3],
        )
        save_sanitized_artifact(out_dir / "owner_1_sample_sanitized.json", sanitized)
        edlit = edlit_from_sanitized(sanitized)
        save_edlit(out_dir / "owner_1_sample_edlit.json", edlit)
        insert_result = insert_block(
            artifact.public,
            tag_artifact,
            edlit,
            after_position=1,
            new_block=424242,
            owner_sensitive=True,
            sanitizer_sensitive=True,
            sanitizer_seed=555,
        )
        save_dynamic_result(out_dir / "owner_1_insert_result.json", insert_result)
        modify_result = modify_block(
            artifact.public,
            tag_artifact,
            edlit,
            position=2,
            new_block=787878,
            owner_sensitive=False,
            sanitizer_sensitive=True,
            sanitizer_seed=777,
        )
        save_dynamic_result(out_dir / "owner_1_modify_result.json", modify_result)
        delete_result = delete_block(edlit, position=3)
        save_dynamic_result(out_dir / "owner_1_delete_result.json", delete_result)
        save_edlit(out_dir / "owner_1_sample_edlit_after_ops.json", edlit)
        challenge = challenge_gen(sanitized, challenge_count=min(3, len(sanitized.sanitized_blocks)), seed=7)
        save_challenge(out_dir / "owner_1_sample_challenge.json", challenge)
        proof = proof_gen(artifact.public, sanitized, challenge)
        save_proof(out_dir / "owner_1_sample_proof.json", proof)
        verify_ok = verify_proof(artifact.public, owner_keys.public_key, sanitized, challenge, proof)

    print("CIAS-SIP setup completed")
    print(f"Setup saved to: {out_dir / 'system_setup.json'}")
    print(f"Owner keys saved to: {out_dir / 'owner_1_keys.json'}")
    if sample_file.exists():
        print(f"Tag artifact saved to: {out_dir / 'owner_1_sample_tags.json'}")
        print(f"Sanitized artifact saved to: {out_dir / 'owner_1_sample_sanitized.json'}")
        print(f"EDLIT saved to: {out_dir / 'owner_1_sample_edlit.json'}")
        print(f"Insert result saved to: {out_dir / 'owner_1_insert_result.json'}")
        print(f"Modify result saved to: {out_dir / 'owner_1_modify_result.json'}")
        print(f"Delete result saved to: {out_dir / 'owner_1_delete_result.json'}")
        print(f"Challenge saved to: {out_dir / 'owner_1_sample_challenge.json'}")
        print(f"Proof saved to: {out_dir / 'owner_1_sample_proof.json'}")
        print(f"Verify result: {verify_ok}")


if __name__ == "__main__":
    main()
