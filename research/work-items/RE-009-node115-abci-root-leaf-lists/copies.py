"""Find every other #115 copy of the u64 leaf descriptor 0x648e1f0 and compare it with the same model object.

rustc emits a vtable once per codegen unit that needs it, so the u64 descriptor of the state-root visitors appears at
several .data.rel.ro addresses. A copy is a 40-byte object whose only relocation words are RELATIVE at +0x18 -> 0x14199b0
(visit) and +0x20 -> 0x14196d0 (children), exactly as 0x648e1f0, and whose bytes equal the model descriptor in probe.bin.

  copies.py --scan       find the copies, their code and data referrers and their owners (copies.json)
  copies.py --verify     check copies.json against #115 (default)
  copies.py --register   write the data-window shard and pin the evidence
A copy is kept when its bytes are raw-equal, it has at least one code referrer, every code referrer (REX.W RIP-relative
lea/mov) lies in an untagged abci code window or, outside every window, in a row of RE-009-node115-abci-function-inventory
whose owners column is component:abci (the rule of RE-009-node115-abci-expected-strs), and no registered data window
overlaps it. The capture is read as data.
"""
import argparse, bisect, collections, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import leaves

ROOT, REL, NL = leaves.ROOT, leaves.REL, leaves.NL
SHARD = "research/data-windows/fp-abci-root-leaf-copies.json"
OUT = HERE / "copies.json"


def model():
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if leaves.digest(blob) != doc["probe_sha256"]:
        raise ValueError("probe.bin digest")
    r = doc["records"][0]
    if r["address"] != hex(leaves.VTABLE) or r["size"] != 40:
        raise ValueError("first record is not the u64 descriptor")
    return r, blob[r["source_offset"]:r["source_offset"] + 40]


def taken():
    reg = json.loads((ROOT / "research/data-windows.json").read_text())
    spans = []
    for path in [None] + [p for p in reg["shards"] if p != SHARD]:
        doc = reg if path is None else json.loads((ROOT / path).read_text())
        for w in doc.get("data_windows", []):
            if w.get("target") == "node115":
                spans.append((w["address"], w["address"] + w["size"], w["id"]))
    return spans


def scan():
    node = leaves.Node()
    rec, body = model()
    by_off = collections.defaultdict(list)
    for o, t, a in node.rela:
        by_off[o].append((t, a))
    ro = node.elf.get_section_by_name(".data.rel.ro")
    lo, hi = ro["sh_addr"], ro["sh_addr"] + ro["sh_size"]
    cands = []
    for off, (leaf, _) in [(0x18, leaves.LEAVES[0x18])]:
        for o, a in node.relative.items():
            if a == leaf and lo <= o - off and o - off + 40 <= hi:
                va = o - off
                words = {x - va: by_off[x] for x in range(va, va + 40) if x in by_off}
                if words == {0x18: [(8, 0x14199b0)], 0x20: [(8, 0x14196d0)]}:
                    cands.append(va)
    cands.sort()
    text = node.elf.get_section_by_name(".text")
    tb, tbody = text["sh_addr"], node.read(text["sh_addr"], text["sh_size"])
    wins = leaves.windows()
    starts = [w[0] for w in wins]
    want = set(cands)
    refs = collections.defaultdict(list)
    for m in re.finditer(rb"[\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", tbody):
        i = m.start() + 3
        dest = tb + i + 4 + struct.unpack_from("<i", tbody, i)[0]
        if dest in want:
            at = tb + m.start()
            k = bisect.bisect_right(starts, at) - 1
            w = wins[k] if k >= 0 and wins[k][0] <= at < wins[k][1] else None
            refs[dest].append(dict(site=hex(at), window=w and w[2], component=w and w[3], dependency=w and w[4]))
    data = collections.defaultdict(list)
    for o, t, a in node.rela:
        if a in want:
            data[a].append(hex(o))
    inv = []
    for line in (HERE.parent / "RE-009-node115-abci-function-inventory/inventory.tsv").read_text().splitlines()[1:]:
        row = line.split(chr(9))
        inv.append((int(row[0], 16), int(row[1], 16), row[6]))
    inv.sort()
    istarts = [x[0] for x in inv]
    for va in cands:
        for r in refs[va]:
            if r["window"] is None:
                at = int(r["site"], 16)
                k = bisect.bisect_right(istarts, at) - 1
                if k >= 0 and inv[k][0] <= at < inv[k][1] and inv[k][2] == "component:abci":
                    r["window"], r["component"] = "inventory-%x" % inv[k][0], "abci"
    spans = taken()
    out = []
    for va in cands:
        target = node.read(va, 40)
        cover = [s[2] for s in spans if s[0] < va + 40 and va < s[1]]
        code = refs[va]
        owners = sorted({(r["component"], r["dependency"]) for r in code}, key=str)
        equal = target == body
        abci = bool(code) and owners == [("abci", None)]
        state = "covered" if cover else ("kept" if equal and abci else "dropped")
        out.append(dict(address=hex(va), size=40, raw_equal=equal, code_references=code, data_references=data[va],
                        owners=owners, covered_by=cover, state=state, target_body_sha256=leaves.digest(target),
                        relocations=[dict(offset=0x18, width=8, kind=8, addend=0x14199b0),
                                     dict(offset=0x20, width=8, kind=8, addend=0x14196d0)]))
        print(hex(va), "raw_equal", equal, "code refs", len(code), "owners", owners, "data refs", len(data[va]),
              "covered by", cover or "-", state)
    doc = dict(target_sha256=leaves.SHA, model_record=rec["address"], source_offset=rec["source_offset"],
               source_body_sha256=leaves.digest(body), records=out)
    OUT.write_text(json.dumps(json.loads(json.dumps(doc)), indent=1) + NL)
    c = collections.Counter(r["state"] for r in out)
    print(len(out), "u64 descriptor objects in .data.rel.ro;", dict(sorted(c.items())))
    print(c["kept"], "kept,", 40 * c["kept"], "B")


def verify():
    node = leaves.Node()
    rec, body = model()
    doc = json.loads(OUT.read_text())
    if doc["source_body_sha256"] != leaves.digest(body) or doc["source_offset"] != rec["source_offset"]:
        raise ValueError("model body")
    kept = []
    for r in doc["records"]:
        va = int(r["address"], 16)
        target = node.read(va, 40)
        if leaves.digest(target) != r["target_body_sha256"] or node.section(va).name != ".data.rel.ro":
            raise ValueError("target " + r["address"])
        words = {o - va: (t, a) for o, t, a in node.rela if va <= o < va + 40}
        if words != {0x18: (8, 0x14199b0), 0x20: (8, 0x14196d0)}:
            raise ValueError("relocations " + r["address"])
        if r["relocations"] != [dict(offset=k, width=8, kind=8, addend=a) for k, (_, a) in sorted(words.items())]:
            raise ValueError("relocation records " + r["address"])
        if (target == body) != r["raw_equal"]:
            raise ValueError("raw_equal " + r["address"])
        if r["state"] == "kept":
            if not (r["raw_equal"] and r["code_references"] and r["owners"] == [["abci", None]] and not r["covered_by"]):
                raise ValueError("kept rule " + r["address"])
            kept.append(r)
    print(len(kept), "of", len(doc["records"]), "copies kept,", 40 * len(kept), "B; all records match #115")
    return doc, kept


def register():
    doc, kept = verify()
    out = []
    for i, r in enumerate(doc["records"]):
        if r not in kept:
            continue
        va = int(r["address"], 16)
        out.append(dict(
            id="node115-abci-root-leaf-u64-copy-%x" % va, target="node115", component="abci",
            label="u64 leaf descriptor copy of the state-root visitors (drop none, size 8, align 8, visit 0x14199b0, children 0x14196d0) (%#x)" % va,
            section=".data.rel.ro", address=va, size=40, target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/probe.bin", encoding="binary", offset=doc["source_offset"], length=40,
                        body_sha256=doc["source_body_sha256"]),
            source_kind="rustc 1.95.0 object of the RE-002-node115-elf-root-shapes model (build.sh, large-payload build), the same u64 descriptor object as 0x648e1f0; relocation addends from #115 .rela.dyn",
            boundary_basis="one 40-byte .data.rel.ro input section in the model; the #115 object has RELATIVE words only at the model offsets +0x18 and +0x20, to the same two methods as 0x648e1f0",
            evidence=REL + "/copies.json",
            relocations=dict(path=REL + "/copies.json", pointer=["records", i, "relocations"])))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=out), separators=(",", ":")) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "copies.json"):
        reg["evidence_sha256"][REL + "/" + name] = leaves.digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL)
    print("registered", len(out), "data windows", 40 * len(out), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    for flag in ("--scan", "--register", "--verify"):
        mode.add_argument(flag, action="store_true")
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.register:
        return register()
    verify()


if __name__ == "__main__":
    main()
