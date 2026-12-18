"""Rebuild the owned CValidatorState writer using the shared validator comparator."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "borrowed", HERE.parent / "RE-008-i3928-staking-validator-borrowed-115/verify.py")
borrowed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(borrowed)

NAME = "validator_owned"
START, END, CALL = 0x3C39CF0, 0x3C3A005, 0x418CE4B
CALLEES = {0x419A5C0: 172}
CONTROL_FLAGS = borrowed.FLAGS
FLAGS = CONTROL_FLAGS + ["-Cllvm-args=-enable-load-pre=false -simplifycfg-hoist-common=false"]
KEY_PREFIX = b"\x0f\x10\x05"
ANON = ".Lanon.9e326cdee2eca54c756a9820d6b0e53b."
TIME = ".text._ZN3enc4time17h0fcedb9a8c396107E"
PLAN = [
    (0xA0, 2, ANON + "1", 0x459F78),
    (0xB3, 4, TIME, 0x419A5C0),
    (0xFB, 2, ".rodata." + ANON + "2", 0x7BBEA8),
    (0x11D, 2, ANON + "1", 0x459F78),
    (0x12D, 4, TIME, 0x419A5C0),
    (0x173, 2, ".rodata." + ANON + "3", 0x7BBEBF),
    (0x1B7, 4, borrowed.MARKER, 0x3D52310),
    *((off, 4, borrowed.RESERVE, 0x43BD910)
      for off in (0x1F3, 0x214, 0x23C, 0x264, 0x28E, 0x2B9, 0x2DD, 0x304)),
]
VARIANTS = [("0x83", "0x82"), ("&x.changed", "&x.registered"), ("0xc2 |", "0xc0 |"),
            ('"register_time"', '"register_timE"'),
            ('"last_signer_change_time"', '"Last_signer_change_time"'),
            ('"delegations_blocked"', '"Delegations_blocked"')]

if __name__ == "__main__":
    borrowed.run(sys.modules[__name__])
