"""Rebuild rmp-serde Compound::serialize_field::<Option<Address>> (key "to") and compare it with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

T = "SerializeStruct$GT$15serialize_field"
ROLE = ("rmp-serde 1.3.0 <Compound<&mut FallibleWriter, DefaultConfig> as SerializeStruct>::serialize_field::<Option<alloy-primitives 1.7.3 Address>>"
        " for key 'to' (Option::serialize and serialize_none inlined), caller 0x5b5f410; Address writer 0x4e2e850")
EXPECTED = {
    0x5B6BF30: (T, ROLE),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
