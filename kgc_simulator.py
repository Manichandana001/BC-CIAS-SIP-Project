from ciassip_core.app_flow import SETUP_PATH, ensure_setup


def kgc_setup():
    artifact = ensure_setup()
    print("[KGC] CIAS-SIP setup completed")
    print(f"[KGC] Public parameters saved to {SETUP_PATH}")
    print(f"[KGC] Curve = {artifact.public.curve}")


if __name__ == "__main__":
    kgc_setup()
