"""Count what is compared and what is missing for the counted consensus functions of node #115 (issue #3926).

Four kinds of evidence, each for the functions that RE-008-node115-consensus-owned-inventory counts: call targets,
relocation fields, referenced data, unwind records. Reads repository files and the node binary as data; nothing is run.
Usage: python3 ledger.py [--write]   prints the counts; --write stores summary.json, functions.tsv and data.tsv, otherwise
the function set and the decoded destinations must equal the stored ones. Coverage moves with the registry and is only reported.
"""
import bisect
import csv
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs, x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
INV = ITEMS / "RE-008-node115-consensus-owned-inventory"
sys.path[:0] = [str(ROOT / "tools"), str(INV)]
import byte_progress  # noqa: E402
import elf_index  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
UNWIND = ("RE-002-node115-unwind-comparison", "RE-002-i11364-build-variants")
BOUND = "equal unwind program"  # boundary_basis of packets whose verify.py compares the unwind program and the LSDA


def tsv(path):
    with path.open() as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def main():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA:
        sys.exit("wrong target digest")
    secs = [s for s in elf_index.sections(raw) if s["flags"] & 2 and s["address"]]

    secs.sort(key=lambda s: s["address"])
    bases = [s["address"] for s in secs]

    def section(va):
        k = bisect.bisect_right(bases, va) - 1
        return secs[k] if k >= 0 and va < bases[k] + secs[k]["size"] else None

    def read(va, n):
        s = section(va)
        return raw[s["offset"] + va - s["address"]:][:n]

    relative, imported = {}, set()
    for s in elf_index.sections(raw):
        if s["name"] in (".rela.dyn", ".rela.plt"):
            for i in range(0, s["size"], 24):
                off, info, add = struct.unpack_from("<QQq", raw, s["offset"] + i)
                if info & 0xffffffff == 8:
                    relative[off] = add
                elif info & 0xffffffff in (6, 7):
                    imported.add(off)

    from total import count, rows  # the counting rule of the inventory
    from graph import Graph
    table = rows("inventory.tsv") + rows("candidates.tsv")
    counted = count(Graph(raw), table)
    ends = {int(r["start"], 16): int(r["end"], 16) for r in table}

    windows, code = {}, set()
    for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        if w["target"] == "node115":
            code.add(w["start"])
            if w["start"] in counted and w["end"] == ends[w["start"]]:
                windows[w["start"]] = w
    doc = json.loads((ROOT / "research/data-windows.json").read_text())
    data = list(doc["data_windows"])
    for shard in doc["shards"]:
        data += json.loads((ROOT / shard).read_text())["data_windows"]
    data = sorted((w["address"], w["address"] + w["size"]) for w in data if w.get("target") == "node115")
    first = [d[0] for d in data]

    def compared(va):
        """(section, whether the object at va is compared or resolved)"""
        s = section(va)
        name = s["name"] if s else "-"
        if name == ".text":
            return name, va in code
        if name == ".plt":  # an import stub: jmp [rip + slot]
            stub = read(va, 6)
            return name, stub[:2] == b"\xff\x25" and va + 6 + int.from_bytes(stub[2:], "little", signed=True) in imported
        if name == ".got":
            return name, va in imported or relative.get(va) in code
        k = bisect.bisect_right(first, va) - 1
        return name, k >= 0 and va < data[k][1]

    equal = set()
    for packet in UNWIND:
        equal |= {int(r["start"], 16) for r in tsv(ITEMS / packet / "results.tsv") if r["result"] == "equal"}
    equal |= {int(r["start"], 16) for r in tsv(ITEMS / "RE-008-node115-consensus-unwind-join/supplement.tsv") if r["unwind"] == "equal"}

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    documents, functions, fields, unwind = {}, [], Counter(), Counter()
    destinations = {"calls": {}, "data": {}}
    for start in sorted(counted):
        end = ends[start]
        for ins in md.disasm(read(start, end - start), start):
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    destinations["data"].setdefault(ins.address + ins.size + op.mem.disp, set()).add(start)
                elif op.type == x86.X86_OP_IMM and ins.mnemonic in ("call", "jmp") and not start <= op.imm < end:
                    destinations["calls"].setdefault(op.imm, set()).add(start)
        window = windows.get(start)
        number = done = 0
        if window and window.get("relocations"):
            ref = window["relocations"]
            listed = documents.get(ref["path"]) or documents.setdefault(ref["path"], json.loads((ROOT / ref["path"]).read_text()))
            for key in ref["pointer"]:
                listed = listed[key]
            for row in listed:
                kind, at = row.get("kind", row.get("type")), start + row["offset"]
                value = int.from_bytes(read(at, 4), "little", signed=True)
                if kind in (19, 22, 23):
                    name, good = "thread-local", True  # the value itself is checked by tools/byte_progress.py
                else:
                    name, good = compared(at + value + (-row["addend"] if -8 <= row["addend"] <= -4 else 4))
                fields[name, good] += 1
                number += 1
                done += good
        state = ("no window" if window is None else "bulk comparison" if start in equal
                 else "own packet" if BOUND in window["boundary_basis"] else "no verdict")
        unwind[state] += 1
        functions.append([hex(start), end - start, "yes" if window else "no", number, done, state])

    calls = Counter()
    for va in destinations["calls"]:
        calls["counted" if va in counted else "registered" if va in code else
              "import stub" if section(va) and section(va)["name"] == ".plt" else "no window"] += 1
    objects, listing = Counter(), []
    for va in sorted(destinations["data"]):
        name, good = compared(va)
        objects[name, good] += 1
        listing.append([hex(va), name, len(destinations["data"][va]), "yes" if good else "no"])
    result = {
        "target_sha256": SHA, "functions": len(counted), "bytes": sum(ends[s] - s for s in counted),
        "with_window": len(windows), "direct_call_targets": dict(sorted(calls.items())),
        "relocation_fields": {f"{n} {'compared' if g else 'open'}": v for (n, g), v in sorted(fields.items())},
        "referenced_objects": {f"{n} {'compared' if g else 'open'}": v for (n, g), v in sorted(objects.items())},
        "unwind_records": dict(sorted(unwind.items()))}
    print(json.dumps(result, indent=1, sort_keys=True))
    if "--write" in sys.argv:
        (HERE / "summary.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
        for name, head, body in (("functions.tsv", ["start", "size", "window", "fields", "fields_compared", "unwind"], functions),
                                 ("data.tsv", ["address", "section", "users", "compared"], listing)):
            with (HERE / name).open("w", newline="") as handle:
                w = csv.writer(handle, delimiter="\t", lineterminator="\n")
                w.writerows([head] + body)
    same = [r["start"] for r in tsv(HERE / "functions.tsv")] == [f[0] for f in functions]
    same &= [(r["address"], r["users"]) for r in tsv(HERE / "data.tsv")] == [(d[0], str(d[2])) for d in listing]
    print("stored function set and data destinations", "match" if same else "DIFFER")
    sys.exit(not same)


if __name__ == "__main__":
    main()
