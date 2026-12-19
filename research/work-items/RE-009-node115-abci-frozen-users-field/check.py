"""Rebuild the Option<set> field writer (key frozen_users) and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

ROLE = "Option<BTreeSet<_>> under the constant key frozen_users, &mut FallibleWriter writer"
EXPECTED = {
    0x293D2F0: ("serialize_field", ROLE),
    0x3D370B0: ("serialize_field", ROLE),
    0x5AB08E0: ("serialize_field", ROLE),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
