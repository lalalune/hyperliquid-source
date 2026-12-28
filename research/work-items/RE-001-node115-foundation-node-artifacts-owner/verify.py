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


EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD', '77f8c81cdcad80d4d6a4c8403f5be6e3449f7f3d', '$ python3 verify.py --apply   (registry as on main)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 24, "owner": "node-runtime", "verdicts": {"kept: no node_artifacts reference in its code": {"windows": 1, "bytes": 134}, "move or at its owner": {"windows": 23, "bytes": 3022}}}', 'rewrote 4 shards; moved 23', '$ cut -f1,2,4,5 review.tsv   (before the move)', 'window_id\tstart_va\tverdict\tevidence', 'node115-p01-indexed-artifact-14ff880\t0x14ff880\tmove\tcalled 0x14ffdb7 from 0x14ffda0 (NodeMetadata); called 0x14ffed7 from 0x14ffec0 (VisorMetadata); called 0x14fffe9 from 0x14fffd0 (HotfixMetadata); called 0x15000f7 from 0x15000e0 (PublisherBinaryMetadata); call 0x14ff8ff -> 0x1577810 (node_artifacts)', 'node115-p01-indexed-artifact-14ffda0\t0x14ffda0\tmove\tcall 0x14ffdb7 -> 0x14ff880 (IndexedArtifactSerde); call 0x14ffea5 -> 0x150c210 (node_artifacts)', 'node115-p01-indexed-artifact-14ffec0\t0x14ffec0\tmove\tcall 0x14ffed7 -> 0x14ff880 (IndexedArtifactSerde); call 0x14fffbd -> 0x150c210 (node_artifacts)', 'node115-p01-indexed-artifact-14fffd0\t0x14fffd0\tmove\tcall 0x14fffe9 -> 0x14ff880 (IndexedArtifactSerde); call 0x15000c7 -> 0x150c210 (node_artifacts)', 'node115-p01-indexed-artifact-15000e0\t0x15000e0\tmove\tcall 0x15000f7 -> 0x14ff880 (IndexedArtifactSerde); call 0x15001d4 -> 0x150c210 (node_artifacts)', 'node115-p01-indexed-artifact-15001f0\t0x15001f0\tmove\tcalled 0x150648a from 0x1506410 (node_artifacts)', 'node115-fp-w3-enum-indexed-artifact-content-json-1500470\t0x1500470\tmove\t"lea 0x1500568 -> 0x46593e via slot 0x63fbf90 ""NodeMetadata"""', 'node115-fp-w3-exp-067-struct-indexedartifactserde-1500a40\t0x1500a40\tmove\t"lea 0x1500a4b -> 0x465923 ""struct IndexedArtifactSerde"""', 'node115-fp-w4-1585010\t0x1585010\tmove\t"lea 0x158501b -> 0x4681f9 ""struct SignedIndexedUpload"""', 'node115-fp-w3-exp-084-struct-nodeartifact-15a0290\t0x15a0290\tmove\t"lea 0x15a029b -> 0x468883 ""struct NodeArtifact"""', 'node115-serde-fields-15b68f0\t0x15b68f0\tmove\tcalled 0x157b149 from 0x157af30 (node_artifacts)', 'node115-fp-w4-15b8ab0\t0x15b8ab0\tmove\t"lea 0x15b8abb -> 0x4691a0 ""struct VisorMetadata"""', 'node115-fp-w4-15b8ad0\t0x15b8ad0\tmove\t"lea 0x15b8adb -> 0x46917c ""struct HotfixArgs"""', 'node115-fp-w4-15b8af0\t0x15b8af0\tmove\t"lea 0x15b8afb -> 0x4691b4 ""struct HotfixMetadata"""', 'node115-fp-w4-15b8b10\t0x15b8b10\tmove\t"lea 0x15b8b1b -> 0x4691d6 ""struct PublisherBinaryMetadata"""', 'node115-fp-w4-50d9080\t0x50d9080\tmove\t"lea 0x50d908b -> 0x4681f9 ""struct SignedIndexedUpload"""', 'node115-fp-w3-exp-084-struct-nodeartifact-5616b50\t0x5616b50\tmove\t"lea 0x5616b5b -> 0x468883 ""struct NodeArtifact"""', 'node115-fp-w3-enum-indexed-artifact-content-json-57c41a0\t0x57c41a0\tmove\t"lea 0x57c4298 -> 0x93608b via slot 0x64b0a28 ""NodeMetadata"""', 'node115-fp-w3-exp-067-struct-indexedartifactserde-57d19b0\t0x57d19b0\tmove\t"lea 0x57d19bb -> 0x465923 ""struct IndexedArtifactSerde"""', 'node115-serde-fields-59ff7b0\t0x59ff7b0\tkept: no node_artifacts reference in its code\t', 'node115-fp-w4-5a2f290\t0x5a2f290\tmove\t"lea 0x5a2f29b -> 0x4691b4 ""struct HotfixMetadata"""', 'node115-fp-w4-5a2f390\t0x5a2f390\tmove\t"lea 0x5a2f39b -> 0x4691a0 ""struct VisorMetadata"""', 'node115-fp-w4-5a2f430\t0x5a2f430\tmove\t"lea 0x5a2f43b -> 0x4691d6 ""struct PublisherBinaryMetadata"""', 'node115-fp-w4-5a2f4d0\t0x5a2f4d0\tmove\t"lea 0x5a2f4db -> 0x46917c ""struct HotfixArgs"""', '$ python3 verify.py   (after the move)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 24, "owner": "node-runtime", "verdicts": {"kept: no node_artifacts reference in its code": {"windows": 1, "bytes": 134}, "move or at its owner": {"windows": 23, "bytes": 3022}}}', '$ cut -f4 review.tsv | sort | uniq -c', '     23 at its owner', '      1 kept: no node_artifacts reference in its code', '      1 verdict', '$ tail -23 ../RE-001-node115-function-owners/moved-windows.tsv', '0x14ff880\tnode115-p01-indexed-artifact-14ff880\tfoundation\tvendored-crates\tnode-runtime\tvendored-crates\t', '0x14ffda0\tnode115-p01-indexed-artifact-14ffda0\tfoundation\t\tnode-runtime\t\t', '0x14ffec0\tnode115-p01-indexed-artifact-14ffec0\tfoundation\t\tnode-runtime\t\t', '0x14fffd0\tnode115-p01-indexed-artifact-14fffd0\tfoundation\t\tnode-runtime\t\t', '0x15000e0\tnode115-p01-indexed-artifact-15000e0\tfoundation\t\tnode-runtime\t\t', '0x15001f0\tnode115-p01-indexed-artifact-15001f0\tfoundation\t\tnode-runtime\t\t', '0x1500470\tnode115-fp-w3-enum-indexed-artifact-content-json-1500470\tfoundation\t\tnode-runtime\t\t', '0x1500a40\tnode115-fp-w3-exp-067-struct-indexedartifactserde-1500a40\tfoundation\t\tnode-runtime\t\t', '0x1585010\tnode115-fp-w4-1585010\tfoundation\t\tnode-runtime\t\t', '0x15a0290\tnode115-fp-w3-exp-084-struct-nodeartifact-15a0290\tfoundation\t\tnode-runtime\t\t', '0x15b68f0\tnode115-serde-fields-15b68f0\tfoundation\t\tnode-runtime\t\t', '0x15b8ab0\tnode115-fp-w4-15b8ab0\tfoundation\t\tnode-runtime\t\t', '0x15b8ad0\tnode115-fp-w4-15b8ad0\tfoundation\t\tnode-runtime\t\t', '0x15b8af0\tnode115-fp-w4-15b8af0\tfoundation\t\tnode-runtime\t\t', '0x15b8b10\tnode115-fp-w4-15b8b10\tfoundation\t\tnode-runtime\t\t', '0x50d9080\tnode115-fp-w4-50d9080\tfoundation\t\tnode-runtime\t\t', '0x5616b50\tnode115-fp-w3-exp-084-struct-nodeartifact-5616b50\tfoundation\t\tnode-runtime\t\t', '0x57c41a0\tnode115-fp-w3-enum-indexed-artifact-content-json-57c41a0\tfoundation\t\tnode-runtime\t\t', '0x57d19b0\tnode115-fp-w3-exp-067-struct-indexedartifactserde-57d19b0\tfoundation\t\tnode-runtime\t\t', '0x5a2f290\tnode115-fp-w4-5a2f290\tfoundation\t\tnode-runtime\t\t', '0x5a2f390\tnode115-fp-w4-5a2f390\tfoundation\t\tnode-runtime\t\t', '0x5a2f430\tnode115-fp-w4-5a2f430\tfoundation\t\tnode-runtime\t\t', '0x5a2f4d0\tnode115-fp-w4-5a2f4d0\tfoundation\t\tnode-runtime\t\t', '', 'Re-applied on a newer main (the first apply was never pushed):', '$ git rev-parse HEAD', '7654decf3e028b47bed2af992a4fdf4a1b89fc7e', '$ python3 verify.py --apply', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 24, "owner": "node-runtime", "verdicts": {"kept: no node_artifacts reference in its code": {"windows": 1, "bytes": 134}, "move or at its owner": {"windows": 23, "bytes": 3022}}}', 'rewrote 4 shards; moved 23', '$ python3 verify.py   (after the move)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 24, "owner": "node-runtime", "verdicts": {"kept: no node_artifacts reference in its code": {"windows": 1, "bytes": 134}, "move or at its owner": {"windows": 23, "bytes": 3022}}}', '$ cut -f4 review.tsv | sort | uniq -c', '     23 at its owner', '      1 kept: no node_artifacts reference in its code', '      1 verdict']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    shards = {p: json.loads((ROOT / p).read_text()) for p in reg["shards"]}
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
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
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
            (ROOT / p).write_text(json.dumps(shards[p], separators=(",", ":")) + "\n")
        if moved:
            with (ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv").open("a") as fh:
                fh.write("".join(table))
            (PACKET / "moved.tsv").write_text("window_id\tstart_va\tcomponent\n" + "".join(moved))
        print("rewrote", len(touched), "shards; moved", len(moved))


if __name__ == "__main__":
    main()
