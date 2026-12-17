"""Rebuild the outcome template instance clone and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

CLONE = "app..UnvalidatedTemplateInstance"
ROLE = "Clone of UnvalidatedTemplateInstance"
EXPECTED = {start: (CLONE, ROLE) for start in (
    0x233BCA0, 0x2941180, 0x2CEAD30, 0x3D37830, 0x5115B70, 0x520D500, 0x5434960, 0x5679D10, 0x5B6C8B0)}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
