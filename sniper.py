#!/usr/bin/env python3
"""CLI entrypoint for eos-sniper."""

import sys

from eos_sniper.cli import main

if __name__ == "__main__":
    sys.exit(main())
