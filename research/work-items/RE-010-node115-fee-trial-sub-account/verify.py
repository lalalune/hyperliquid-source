#!/usr/bin/env python3
"""Compare the start-fee-trial and sub-account-modify wrappers of node #115 with rebuilt Rust."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "fee_trial_base", HERE.parent / "RE-010-node115-selection-collectors/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
d, place, imports, check = base.d, base.place, base.imports, base.check
PLT, GOT = base.PLT, base.GOT
SOURCES = ("fee_trial.rs", "sub_account.rs")
FEE_TRIAL = [("hash_key", PLT, 0x4717440), ("find_index", PLT, 0x3ed25b0), ("master", PLT, 0x4716880),
             ("start_trial", GOT, (0x64e50b8, 0x3c18390))]
MODIFY = [("malloc", GOT, (0x64df480, 0x6355830)), ("memcpy", GOT, (0x64df508, "memcpy")),
          ("modify_inner", GOT, (0x64e6a58, 0x366b0d0)), ("handle_error", GOT, (0x64df498, 0x141e264))]

# start: (record name, symbol pattern, operands in order as (symbol part, relocation kind, destination))
TARGETS = {
    0x2385530: ("start_fee_trial", "5probe15start_fee_trial", FEE_TRIAL),
    0x51336a0: ("start_fee_trial", "5probe15start_fee_trial", FEE_TRIAL),
    0x285d1a0: ("sub_account_modify", "5probe18sub_account_modify", MODIFY),
    0x4d52680: ("sub_account_modify", "5probe18sub_account_modify", MODIFY),
}
base.HERE, base.SOURCES, base.TARGETS, base.DEPENDENCY = HERE, SOURCES, TARGETS, {}

if __name__ == "__main__":
    base.main()
