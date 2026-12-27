"""Unwind ledger of mapped_row from the same objects as the orderbook replay."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
from unwind_registry import compiled_frame, frame_digest, frame_sizes  # noqa: E402

PACKET = HERE.parent / "RE-006-node115-orderbook-trailing-row-58eeb20"
VA = 0x58EEB20


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def extract(folder):
    hits = []
    for f in folder.glob("mapped.mapped.*.rcgu.o"):
        obj = uc.Object(f.read_bytes())
        for names, section, offset, size in obj.functions():
            if "mapped_row" in names:
                hits.append((obj, section, offset, size))
    (obj, section, offset, size), = hits
    body, fields = obj.body(section, offset, size)
    source, = json.loads((PACKET / "census.json").read_bytes())["records"]
    check(body == (PACKET / "bodies.bin").read_bytes(), "source section")
    check(list(fields) == [(r["offset"], r["width"]) for r in source["relocations"]], "code fields")
    frame = obj.frame(section, offset)
    i, start, end, (cie, _), at = obj._sites[section, offset]
    rel = obj.relocations(i)
    personality = [[pos - at, kind, obj.symbol(sym), add] for pos, (kind, sym, add) in rel.items()
                   if at <= pos < at + len(cie)]
    table, pos = obj.place(rel[start + 17])
    check(not obj.relocations(table), "unexpected LSDA relocation")
    data = obj.section(table)[pos:pos + len(frame["lsda"])]
    row = dict(cie=cie.hex(), fde=obj.section(i)[start:end].hex(), lsda=data.hex(),
               cie_relocations=personality, lsda_relocations=[])
    check(not uc.differences(compiled_frame(row), frame), "compiled replay")
    return row


def ledger(row):
    target = uc.load_target()
    have, want = compiled_frame(row), target.frame(VA)
    check(not uc.differences(have, want), "unwind mismatch")
    check(len(have["sites"]) == 12 and have["sites"] == want["sites"], "call sites")
    for key in ("cfa", "lsda"):
        for at in range(len(have[key])):
            bad = bytearray(have[key])
            bad[at] ^= 1
            check(uc.differences({**have, key: bytes(bad)}, want) == [key], "undetected byte")
    size, table = frame_sizes(have)
    return ("start\tpacket\tresult\trecord\tfde_bytes\tlsda_bytes\tsymbol\n"
            f"{VA:x}\t{PACKET.name}\tequal\t{frame_digest(have)}\t{size}\t{table}\tmapped_row\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--objects", type=Path)
    args = p.parse_args()
    row = json.loads((HERE / "compiled.json").read_bytes())
    if args.objects:
        check(extract(args.objects) == row, "rebuilt compiler record")
    result = ledger(row)
    check(result == (HERE / "results.tsv").read_text(), "ledger")
    print(result, end="")
