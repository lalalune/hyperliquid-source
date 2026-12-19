"""Rebuild <alloy_primitives::TxKind as Serialize>::serialize for rmp-serde and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

T = "TxKind$u20$as$u20$serde_core..ser..Serialize$GT$9serialize"
ROLE = "alloy-primitives 1.7.3 TxKind::serialize (self.to().serialize) for &mut rmp_serde::Serializer<&mut Vec<u8>>"
EXPECTED = {
    0x26E5610: (T, ROLE + ", callers HyperEVM Legacy/Eip2930 writers 0x2331bf0, 0x2332eb0, 0x233af30; Address writer 0x298ac30"),
    0x3F47010: (T, ROLE + ", callers 0x44ec9f0, 0x44ed9b0, 0x44fbeb0; Address writer 0x3d40000"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
