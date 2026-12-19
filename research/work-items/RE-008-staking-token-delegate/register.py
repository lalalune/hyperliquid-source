"""Reuse the existing staking adapter to register the local census."""
import runpy
from census import HERE

if __name__ == "__main__":
    runpy.run_path(str(HERE.parent / "RE-008-staking-byte-sequences/register.py"), run_name="__main__")
