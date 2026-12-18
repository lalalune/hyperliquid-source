"""Run the staking shard adapter with this directory's census module."""
import runpy
import census

adapter = census.HERE.parent / "RE-008-staking-byte-sequences/register.py"
runpy.run_path(str(adapter), run_name="__main__")
