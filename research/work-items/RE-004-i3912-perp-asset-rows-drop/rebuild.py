"""RE-004 #3912: 0x485a190 of node #115 is the drop of Result<Vec<PerpAssetInfo>, rmp_serde Error>.

  rebuild.py --check       compare the committed bodies with the target FDEs, resolve every relocation, check the callers
  rebuild.py --rebuild     rebuild the harness (Cargo, rustc 1.95.0, ThinLTO, 16 CGUs) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   the drops for other row types, and a corrupted body

The harness is the one of RE-004-node115-perp-meta-rmp-decoders, unchanged. Its reader of PerpMeta (0x4be2cc0) calls
the reader of the `universe` rows (0x4a34f10), and that reader calls this drop on its error paths.
"""
from pathlib import Path
import importlib.util
import json
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
META = HERE.parent / "RE-004-node115-perp-meta-rmp-decoders"
spec = importlib.util.spec_from_file_location("perp_meta_rmp_decoders", META / "rebuild.py")
meta = importlib.util.module_from_spec(spec)
spec.loader.exec_module(meta)
fde_packet = meta.fde_packet

DROP, ROWS, PERP_META = 0x485a190, 0x4a34f10, 0x4be2cc0
ROWS_READER = r"9any_inner.*10VecVisitor\w*8trackers13PerpAssetInfoE"


def drop_of(row):
    return r"13drop_in_place\w*6ResultI\w*3vec3VecNtNtCs[0-9A-Za-z]+_16alt_state_decode" + row + r"ENt\w*9rmp_serde6decode5Error"


ROWS_DROP = drop_of("8trackers13PerpAssetInfo")
WINDOWS = [dict(meta.COMMON, va=DROP, symbol=ROWS_DROP),
           dict(meta.COMMON, va=ROWS, symbol=ROWS_READER, callees={ROWS_DROP: DROP})]
NEGATIVES = [(f"drop for rows of {label}", dict(meta.COMMON, va=DROP, symbol=drop_of(row)))
             for label, row in (("SubAccount", "7records10SubAccount"), ("ExtraAgent", "6agents10ExtraAgent"))]


def build(_, w):
    return meta.build(META / "harness", w)


def callers():
    """The matched PerpMeta reader calls, by compiled name, the rows reader at 0x4a34f10 and nothing else there."""
    record = next(r for r in json.loads((META / "records.json").read_text(encoding="utf-8"))["records"] if r["start"] == PERP_META)
    to = {r["symbol"] for r, d in zip(record["relocations"], record["destinations"]) if int(d["destination"], 16) == ROWS}
    fde_packet.check(len(to) == 1 and re.search(ROWS_READER, *to), f"PerpMeta reader calls {to} at {ROWS:#x}")
    print(f"CALLER OK: {PERP_META:#x} calls {ROWS:#x} as {to.pop()}")


if __name__ == "__main__":
    callers()
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
