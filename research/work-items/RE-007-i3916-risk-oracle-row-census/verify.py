#!/usr/bin/env python3
"""Re-derive the oracle-row census from the pinned #115 binary and run its mutation controls.

    python3 verify.py
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import census  # noqa: E402


def main():
    status = census.main([])
    status |= census.main(["--self-test"])
    print("verify: ok" if status == 0 else "verify: FAIL")
    return status


if __name__ == "__main__":
    sys.exit(main())
