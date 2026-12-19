"""Rebuild the rmp-serde Compound::serialize_field instances and compare them with node 115. Usage: check.py --out DIR [--write]"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

F = "serialize_field"
EXPECTED = {
    0x282EEF0: (F, "Time newtype field, runtime key, owned Vec<u8> writer"),
    0x5B699C0: (F, "Time newtype field, runtime key, owned Vec<u8> writer"),
    0x282F170: (F, "chrono NaiveDateTime field, runtime key, &mut FallibleWriter writer"),
    0x44FCAA0: (F, "chrono NaiveDateTime field, runtime key, &mut FallibleWriter writer"),
    0x4E0DA40: (F, "chrono NaiveDateTime field, runtime key, &mut FallibleWriter writer"),
    0x44FC140: (F, "chrono NaiveDateTime field, runtime key, owned Vec<u8> writer"),
    0x282F070: (F, "u64 field, key bridge2_withdraw_fee, owned Vec<u8> writer"),
    0x44FCF60: (F, "u64 field, key bridge2_withdraw_fee, owned Vec<u8> writer"),
    0x5B6B390: (F, "u64 field, key bridge2_withdraw_fee, owned Vec<u8> writer"),
    0x282FD60: (F, "set field written by collect_seq, key halted_assets, owned Vec<u8> writer"),
    0x44F8DF0: (F, "set field written by collect_seq, key halted_assets, owned Vec<u8> writer"),
    0x5B689C0: (F, "set field written by collect_seq, key halted_assets, owned Vec<u8> writer"),
}

if __name__ == "__main__":
    harness.main(HERE, EXPECTED)
