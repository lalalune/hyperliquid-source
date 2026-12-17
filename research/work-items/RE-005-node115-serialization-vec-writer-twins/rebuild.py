"""RE-005: five node #115 encoders that write into a Vec<u8>, relocation-qualified (4,307 B).

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

Bodies stay unlinked; call destinations are read from #115 and checked, not placed.
"""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fde_packet  # noqa: E402

GROW_1, GROW_2 = 0x231e050, 0x5963a10  # RawVecInner::reserve::do_reserve_and_handle, one copy per code unit
ORDER = {"varint_u64_ordered": 0x2935e30, "do_reserve_and_handle": GROW_1}
CHUNKS = dict(lib="lib.rs", prog="chunks.rs", units=3, symbol="^three_vec$")
WINDOWS = [
    dict(CHUNKS, va=0x2a01300, callees=ORDER),
    dict(CHUNKS, va=0x5b3e0b0, cfg=["plain"], callees={"varint_u64": 0x5822910, "do_reserve_and_handle": GROW_2}),
    dict(va=0x4e09fe0, lib="lib.rs", prog="state_record.rs", units=4, symbol="11StateRecord.*6encode.*5Vecer",
         callees={"varint_usize": 0x5822910, "6Elem32": 0x542c880, "5Vec64": 0x5b56bf0, "10AddrSetRawNt.*6encode": 0x542d2c0,
                  "9enc_large": 0x5200b30, "9enc_small": 0x5826990, "4Tail": 0x582bf00, "do_reserve_and_handle": GROW_2}),
    dict(va=0x2cd6de0, lib="lib_enum_order.rs", prog="enum_order.rs", units=4, symbol="5Enum6.*6encode",
         callees=dict(ORDER, varint_u32_ordered=0x2935c50, **{"11TwoNiches32": 0x2702610, "Ahj20_": 0x2788120,
                      "6VecSig": 0x232d9e0, "11ThreeChunks": 0x2a01300})),
    dict(va=0x5820410, lib="lib_enum_plain.rs", prog="enum_plain.rs", units=4, symbol="5Enum6.*6encode",
         callees={"varint_usize": 0x5822910, "5m_tag3put": 0x5b2c010, "11TwoNiches32": 0x5ab7ba0, "Ahj20_": 0x5822260,
                  "6VecSig": 0x5b56d20, "11ThreeChunks": 0x5b3e0b0, "do_reserve_and_handle": GROW_2}),
]
BY = {w["va"]: w for w in WINDOWS}
NEGATIVES = [
    ("last chunk result forwarded instead of rewrapped", dict(BY[0x2a01300], symbol="^neg_three_fwd$", cfg=["neg"])),
    ("varint with a byte-order argument", dict(BY[0x5b3e0b0], cfg=[])),
    ("state record with a flat tail", dict(BY[0x4e09fe0], symbol="12NegStateFlat.*6encode.*5Vecer", cfg=["neg"])),
    ("VecWriter::write marked inline", dict(BY[0x2cd6de0], cfg=["neg"])),
    ("enum writer without a byte-order argument", dict(BY[0x5820410], va=0x2cd6de0)),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES)
