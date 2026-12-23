"""Rebuild the pretty-JSON writer of the DelayedAction struct and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

ROLE = "Serialize (serde_json PrettyFormatter) of the six-field DelayedAction (user, action, id, is_frontend, expires_after, broadcaster)"
EXPECTED = {
    0x2755630: ("DelayedAction", ROLE),
    0x3BEEE80: ("DelayedAction", ROLE),
    0x4D75560: ("DelayedAction", ROLE),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
