"""Move the foundation windows of node_artifacts types to node-runtime, after checking each body in #115.

Reads the #115 ELF as data (never runs it). For every candidate the check finds, in its own code,
(a) a RIP-relative lea that reaches a node_artifacts type or variant name (directly in .rodata, or through a
(&str) pair in .data.rel.ro filled by an R_X86_64_RELATIVE relocation), or (b) a direct call to a registered
window whose label names a node_artifacts type, or (c) a direct call to it from such a window.
A candidate with none of them is kept in foundation. Only the component changes; a dependency tag stays.
--apply also appends the moves to RE-001-node115-function-owners/moved-windows.tsv.
(default) write review.tsv and summary.json (to --out DIR if given).  --apply also moves the checked windows.
"""
import csv, importlib.util, json, re, struct, sys
from pathlib import Path
import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "tro", ROOT / "research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py")
tro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tro)
TARGET = "node-runtime"
NAMES = ["SignedIndexedUpload", "IndexedArtifactContentSerde", "IndexedArtifactSerde", "PublisherBinaryMetadata",
         "HotfixMetadata", "VisorMetadata", "NodeMetadata", "NodeArtifact", "HotfixArgs", "PublisherBinary"]
TYPE = re.compile("node_artifacts|" + "|".join(NAMES))


def main():
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    blob = tro.ELF.read_bytes()
    assert __import__("hashlib").sha256(blob).hexdigest() == tro.SHA
    sec = tro.sections(blob)
    rel = tro.relative(blob, sec)

    def read(va, n):
        for a, off, s in sec.values():
            if a <= va and va + n <= a + s:
                return blob[off + va - a: off + va - a + n]
        return None

    def named(va):
        raw = read(va, 48)
        if not raw:
            return None
        text = raw.decode("latin-1")
        for pre in ("struct ", "enum ", ""):
            for n in NAMES:
                if text.startswith(pre + n):
                    return pre + n
        return None

    ro = sec[".data.rel.ro"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    shards = {p: json.loads((ROOT / p).read_text(encoding="utf-8")) for p in reg["shards"]}
    where, label_at = {}, {}
    for p, d in shards.items():
        for i, w in enumerate(d.get("windows", [])):
            if w.get("target") == "node115":
                where[w["id"]] = (p, i)
                label_at[w["start"]] = w.get("label") or ""

    calls_from = {}
    for p, d in shards.items():
        for w in d.get("windows", []):
            if w.get("target") == "node115" and TYPE.search(w.get("label") or ""):
                for ins in md.disasm(read(w["start"], w["end"] - w["start"]), w["start"]):
                    if ins.mnemonic == "call" and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                        calls_from.setdefault(ins.operands[0].imm, []).append((ins.address, w["start"]))

    def evidence(w):
        found = []
        for at, caller in sorted(calls_from.get(w["start"], [])):
            if caller != w["start"]:
                found.append("called %s from %s (%s)" % (hex(at), hex(caller), TYPE.search(label_at[caller])[0]))
        for ins in md.disasm(read(w["start"], w["end"] - w["start"]), w["start"]):
            if ins.mnemonic == "call" and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                to = ins.operands[0].imm
                m = TYPE.search(label_at.get(to, ""))
                if m and to != w["start"]:
                    found.append("call %s -> %s (%s)" % (hex(ins.address), hex(to), m[0]))
                continue
            if ins.mnemonic != "lea":
                continue
            op = ins.operands[1]
            if op.mem.base != capstone.x86.X86_REG_RIP:
                continue
            to = ins.address + ins.size + op.mem.disp
            hit = named(to)
            via = ""
            if not hit and ro[0] <= to < ro[0] + ro[2] and to in rel:
                hit, via = named(rel[to]), " via slot %s" % hex(to)
                to = rel[to]
            if hit:
                found.append("lea %s -> %s%s \"%s\"" % (hex(ins.address), hex(to), via, hit))
        return found

    rows, todo, size = [], [], {}
    for c in csv.DictReader((PACKET / "candidates.tsv").open(), delimiter="\t"):
        row = {"window_id": c["window_id"], "start_va": c["start_va"], "size": c["size"]}
        loc = where.get(c["window_id"])
        if not loc:
            row["verdict"] = "not in registry"
        else:
            w = shards[loc[0]]["windows"][loc[1]]
            ev = evidence(w)
            row["evidence"] = "; ".join(ev)
            if hex(w["start"]) != c["start_va"] or w["end"] - w["start"] != int(c["size"]):
                row["verdict"] = "extent changed"
            elif w["component"] == TARGET:
                row["verdict"] = "at its owner"
            elif not ev:
                row["verdict"] = "kept: no node_artifacts reference in its code"
            elif w["component"] == "foundation":
                row["verdict"] = "move"
                todo.append((loc, w))
            else:
                row["verdict"] = "registered elsewhere"
        v = "move or at its owner" if row["verdict"] in ("move", "at its owner") else row["verdict"]
        size.setdefault(v, [0, 0])
        size[v][0] += 1
        size[v][1] += int(c["size"])
        rows.append(row)
    cols = ["window_id", "start_va", "size", "verdict", "evidence"]
    with (out / "review.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        for r in rows:
            wr.writerow({k: r.get(k, "") for k in cols})
    summary = {"target_sha256": tro.SHA, "candidates": len(rows), "owner": TARGET,
               "verdicts": {k: {"windows": v[0], "bytes": v[1]} for k, v in sorted(size.items())}}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    if "--apply" in sys.argv:
        touched, moved, table = set(), [], []
        for (p, i), w in todo:
            table.append("\t".join([hex(w["start"]), w["id"], w["component"], w.get("dependency", ""), TARGET,
                                    w.get("dependency", ""), ""]) + "\n")
            w["component"] = TARGET
            touched.add(p)
            moved.append("%s\t%s\t%s\n" % (w["id"], hex(w["start"]), TARGET))
        for p in sorted(touched):
            (ROOT / p).write_text(json.dumps(shards[p], separators=(",", ":")) + "\n", encoding="utf-8")
        if moved:
            with (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open("a") as fh:
                fh.write("".join(table))
            (PACKET / "moved.tsv").write_text("window_id\tstart_va\tcomponent\n" + "".join(moved), encoding="utf-8")
        print("rewrote", len(touched), "shards; moved", len(moved))


if __name__ == "__main__":
    main()
