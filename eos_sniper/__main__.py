"""Allow running via `python3 -m eos_sniper`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
