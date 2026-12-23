"""Allow running the package via `python -m ioc_extractor`."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
