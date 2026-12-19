"""Rebuild the pretty-JSON writer of the user_to_multi_sig_signers struct and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

ROLE = "Serialize (serde_json PrettyFormatter) of the one-field struct user_to_multi_sig_signers"
EXPECTED = {
    0x27576E0: ("MultiSig", ROLE),
    0x3BF2570: ("MultiSig", ROLE),
    0x518B110: ("MultiSig", ROLE),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
