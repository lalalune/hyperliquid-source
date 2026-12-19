"""RE-002: which non-jump-table data objects reached by action-dispatch windows equal compiled bytes, node 115.

For every object in data-refs.tsv that is not a jump table, this looks for bytes kept by a committed packet whose own
verifier requires them to equal both its compiled object's literal and the target bytes at that address:
  RE-010-node115-venue-name-handlers/records.json     copies[].relocations[] rows with a literal: verify.py requires
                                                      rebuilt literal == literal == target bytes at destination;
  RE-010-node115-special-addresses/records.json       records[].cases[] first_16 / key: key_cases() pops the compiled
                                                      .LCPI/.rodata literal at that load and requires it to equal the
                                                      16 target bytes at first_16;
  RE-010-node115-batch-and-link-handlers/records.json objects[] for probe::linked: compiled .rodata constants; its
                                                      verify.py LINKED plan places them at 0x937c0d and requires
                                                      constant == TEXT and the 32 target bytes there == TEXT[:32];
  RE-010-node115-trailing-stop-handler/records.json   relocation rows with format_bytes, the compiled .Lanon data
                                                      for the PC32 field at +57; its verify.py binds that field to
                                                      0x458ca8 and requires format_bytes == the 8 target bytes there;
  RE-010-node115-dispatch-switches/records.json       relocation rows with method reassess_data: its verify.py
                                                      Object.function requires the compiled .Lanon .rodata section
                                                      == pack('<III', 0xf6401a, 0, 0) ('wrong literal') and
                                                      check_router requires the 12 target bytes at that row's
                                                      target_va to equal the same value ('reassess data differs').
An object counts only when one kept byte string covers its whole extent and equals the target bytes here as well.
Writes data-compared.tsv with --refresh, otherwise checks it. Jump tables are counted by jumptables.py.
"""
import argparse
import csv
import importlib.util
import io
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ITEMS = PACKET.parent
spec = importlib.util.spec_from_file_location("ad_data", PACKET / "data.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


LINKED_TEXT = 0x937C0D
FORMAT_TABLE = 0x458CA8
REASSESS_LITERAL = 0xF6401A


def target_bytes(data, secs, va, size):
    for s in secs.values():
        if s["type"] != 8 and s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
            off = s["offset"] + va - s["address"]
            return bytes(data[off:off + size])
    raise SystemExit("address outside file-backed sections: %#x" % va)


def sources():
    out = []
    venue = "RE-010-node115-venue-name-handlers"
    for c in json.loads((ITEMS / venue / "records.json").read_text())["copies"]:
        for r in c["relocations"]:
            if "literal" in r:
                out.append((int(r["destination"], 16), r["literal"].encode(), venue))
    special = "RE-010-node115-special-addresses"
    for rec in json.loads((ITEMS / special / "records.json").read_text())["records"]:
        for case in rec.get("cases", []):
            if case["first_16"] is not None:
                out.append((case["first_16"], bytes.fromhex(case["key"])[:16], special))
    link = "RE-010-node115-batch-and-link-handlers"
    texts = {c for o in json.loads((ITEMS / link / "records.json").read_text())["objects"]
             if "5probe6linked" in o["symbol"] for c in o["constants"]}
    if len(texts) != 1:
        raise SystemExit("expected one compiled linked text")
    out.append((LINKED_TEXT, bytes.fromhex(texts.pop())[:32], link))
    stop = "RE-010-node115-trailing-stop-handler"
    kept = set()

    def walk(x):
        if isinstance(x, dict):
            if x.get("offset") == 57 and x.get("kind") == 2 and "format_bytes" in x:
                kept.add(x["format_bytes"])
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(json.loads((ITEMS / stop / "records.json").read_text()))
    if len(kept) != 1:
        raise SystemExit("expected one compiled formatter table")
    out.append((FORMAT_TABLE, bytes.fromhex(kept.pop()), stop))
    switches = "RE-010-node115-dispatch-switches"
    verify = (ITEMS / switches / "verify.py").read_text()
    literal = REASSESS_LITERAL.to_bytes(4, "little") + bytes(8)
    for needle in ('self.data[label] == struct.pack("<III", 0xf6401a, 0, 0), "wrong literal"',
                   'struct.unpack_from("<III", node.blob, node.offset(literal)) == (0xf6401a, 0, 0)'):
        if needle not in verify:
            raise SystemExit("dispatch-switches verify.py no longer checks the reassess literal")
    vas = set()

    def rows_of(x):
        if isinstance(x, dict):
            if x.get("method") == "reassess_data" and "target_va" in x:
                vas.add(int(x["target_va"], 16))
            for v in x.values():
                rows_of(v)
        elif isinstance(x, list):
            for v in x:
                rows_of(v)
    rows_of(json.loads((ITEMS / switches / "records.json").read_text()))
    for va in sorted(vas):
        out.append((va, literal, switches))
    return out


def build():
    data, secs, _ = D.load()
    kept = sources()
    rows = []
    for r in csv.DictReader(io.StringIO((PACKET / "data-refs.tsv").read_text()), delimiter="\t"):
        if r["kind"] == "jump table":
            continue
        start, size = int(r["start"], 16), int(r["size"])
        native = target_bytes(data, secs, start, size)
        where, equal = "-", 0
        for va, value, name in kept:
            if va <= start and start + size <= va + len(value):
                got = value[start - va:start - va + size]
                where = name
                if got == native:
                    equal = 1
                    break
        rows.append(dict(start=r["start"], size=size, kind=r["kind"], owners=r["owners"], compared_in=where,
                         equal=equal))
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
    wr.writeheader()
    for row in rows:
        wr.writerow(row)
    return buf.getvalue(), rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    tsv, rows = build()
    if args.refresh:
        (PACKET / "data-compared.tsv").write_text(tsv)
    elif (PACKET / "data-compared.tsv").read_text() != tsv:
        raise SystemExit("committed data-compared.tsv differs from a fresh run")
    for scope, keep in (("exclusive", lambda r: r["owners"] == "action-dispatch"), ("all", lambda r: True)):
        sel = [r for r in rows if keep(r)]
        eq = [r for r in sel if r["equal"]]
        print(scope, "non-jump-table objects", len(sel), "bytes", sum(r["size"] for r in sel),
              "equal compiled bytes:", len(eq), "bytes", sum(r["size"] for r in eq))
    print("kept but different:", sum(1 for r in rows if r["compared_in"] != "-" and not r["equal"]))
    print("datacmp.py: OK")


if __name__ == "__main__":
    main()
