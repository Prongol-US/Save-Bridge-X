"""Allow running the CLI via `python -m save_bridge_x`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
