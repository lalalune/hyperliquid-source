"""Use the repository census registrar and the existing staking shard adapter."""
import runpy
import census

if __name__ == "__main__":
    adapter = census.HERE.parent / "RE-008-staking-byte-sequences/register.py"
    runpy.run_path(str(adapter), run_name="__main__")
