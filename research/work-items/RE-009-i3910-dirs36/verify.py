"""Check three Storage directory and formatting callees against static node #115, from the repository root."""
import argparse
from collections import Counter
import csv
import gc
import json
from pathlib import Path
import sys

import capstone as cs

HERE, ROOT = Path(__file__).resolve().parent, Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from byte_progress import compare
from capture import check, encode, extract, frame, inputs, sha
from predict import Search, raw

PACKET = "research/work-items/RE-009-i3910-dirs36/"
EDGES = "research/work-items/RE-009-i3910-storage-integration/edges.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = {"create": 0x5c8f4c0, "nul": 0x141ed40, "display": 0x1500960}
LENGTH = {"create": 3615, "nul": 57, "display": 23}


def checked_artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift " + name)
    print("PASS", name, len(data), sha(data))


def compiler(positive, negative):
    obj = json.loads((HERE / "compiler.json").read_text())
    check(inputs(ROOT) == obj["sources"], "fixture source hashes")
    for variant in ("positive", "negative"):
        lines = (HERE / f"{variant}.log").read_text().splitlines()
        check(all(r["sha256"]+"  "+r["name"] in lines for r in obj[variant].values()),
              "captured compiler unit hashes")
        check(all(value+"  "+p in lines for p, value in obj["sources"].items()
                  if not p.endswith("short.rs" if variant == "positive" else "main.rs")),
              "compiler input hashes")
    check(bool(positive) == bool(negative), "provide both build directories")
    if positive:
        check(encode(extract(positive, negative, ROOT)) == encode(obj), "compiler capture")
    for role, short in obj["short_roots"].items():
        fn = obj["functions"][role]
        check(raw(short) == raw(fn) and short["unwind"] == fn["unwind"] and
              [v[:3] for v in short["fields"]] == [v[:3] for v in fn["fields"]],
              "probe changed root")
    a, b = raw(obj["functions"]["metadata"]), raw(obj["control"])
    check((len(a), len(b)) == (536, 529) and a[:517] == b[:517] and a[517] != b[517],
          "metadata control")
    print("PASS", "fresh ET_REL" if positive else "saved ET_REL",
          len(obj["functions"]), "functions", sha(encode(obj)))
    return obj


def hidden(fill):
    data = bytearray((ROOT / u.TARGET).read_bytes())
    check(sha(data) == TARGET == u.SHA256, "Linux node #115")
    text = next(s for s in u.sections(data) if s["name"] == ".text")
    for key, a in START.items():
        at, n = a + text["offset"] - text["address"], LENGTH[key]
        data[at:at+n] = bytes([fill])*n
    elf = u.Image(bytes(data), u.TARGET_NAMES)
    for key, a in START.items():
        n = LENGTH[key]
        check(elf.body(a, n) == bytes([fill])*n, "all roots hidden")
        del elf.fdes[a]
        check(not any(b < a+n and r["end"] > a for b, r in elf.fdes.items()), "no overlapping FDE")
    return elf


def predict(compiled, fill):
    search = Search(hidden(fill), compiled, START)
    bodies, plan = search.run()
    check(all(len(v) == LENGTH[k] for k, v in bodies.items()), "root sizes")
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    pcs = {hex(i.address) for i in dis.disasm(bodies["create"], START["create"])}
    labels = plan["bindings"]["switch"]["targets"]
    check(len(labels) == 12 and all(x in pcs for x in labels), "every switch label starts an instruction")
    print("PASS hidden", hex(fill), "plan", sha(encode(plan)))
    return bodies, plan


def history(entry, actual, fn):
    out = []
    a = entry["start"]
    while entry:
        check((entry["start"], entry["end"], entry["target_body_sha256"]) ==
              (a, a+len(actual), sha(actual)), "historical range")
        p, ref = entry["source"], entry["relocations"]
        blob = (ROOT / p["path"]).read_bytes()
        if p["encoding"] == "hex":
            blob = bytes.fromhex(blob.decode("ascii"))
        else:
            check(p["encoding"] == "binary", "source encoding")
        code = blob[p["offset"]:p["offset"]+len(actual)]
        check(sha(code) == p["body_sha256"], "historical bytes")
        fields = json.loads((ROOT / ref["path"]).read_text())
        for k in ref["pointer"]:
            fields = fields[k]
        check(all([f["offset"], f.get("kind", f.get("type")), f["addend"]] in
                  [v[:3] for v in fn["fields"]] and f.get("width", 4) == 4 for f in fields),
              "historical fields")
        result = compare(code, actual, fields)
        check(result["relocation_qualified"], "prior qualification")
        out.append(dict(path=p["path"], sha256=sha(code), fields=fields, result=result))
        entry = entry.get("prior_candidate")
    check(code == raw(fn), "unlinked historical and new compiler agreement")
    return out


def calls(t, dis):
    got = {a: target for a, kind, target in rela(t) if kind == 8}
    counts, result, seen, boundaries = Counter(), [], set(), {}
    with (ROOT / EDGES).open() as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            if r["target"] not in set(map(hex, START.values())):
                continue
            a, pc, dst = [int(r[k], 16) for k in ("start", "pc", "target")]
            if a not in boundaries:
                body = t.body(a, t.fdes[a]["end"]-a)
                boundaries[a] = {addr for addr, size, _, _ in dis.disasm_lite(body, a)}
            check(pc in boundaries[a], "caller decode from FDE start")
            [i] = dis.disasm(t.body(pc, 15), pc, count=1)
            [op] = [x for x in i.operands if x.type == cs.CS_OP_MEM and
                    x.mem.base == cs.x86.X86_REG_RIP]
            at = i.address+i.size+op.mem.disp
            check(pc not in seen and a <= pc < pc+i.size <= t.fdes[a]["end"] and
                  i.mnemonic == r["instruction"] and i.disp_size == 4 and
                  pc+i.disp_offset == int(r["field"], 16) and at == int(r["address"], 16),
                  "Storage instruction and boundary")
            if i.mnemonic == "lea":
                check(r["slot"] == r["binding"] == "-" and dst == at, "direct address")
            else:
                check(i.mnemonic in ("mov", "call") and got[at] == dst and
                      r["binding"] == "RELATIVE" and int(r["slot"], 16) == at,
                      "resolved indirect Storage reference")
            seen.add(pc)
            counts[i.mnemonic, dst] += 1
            result.append(dict(start=hex(a), pc=hex(pc), target=hex(dst), address=hex(at),
                               instruction=i.mnemonic, raw=i.bytes.hex()))
    check(counts == {("call", START["create"]): 7, ("mov", START["nul"]): 7,
                     ("lea", START["display"]): 4}, "Storage references")
    return result


def rela(t):
    from struct import iter_unpack
    section = t.secs[".rela.dyn"]
    i = section["offset"]
    return iter_unpack("<QQq", t.data[i:i+section["size"]])


def operands(dis, a, code, expressions):
    details = []
    pos = a
    for i in dis.disasm(code, a):
        check(i.address == pos, "instruction boundary")
        pos += i.size
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k, width, target = i.disp_offset, i.disp_size, pos + op.mem.disp
            elif op.type == cs.CS_OP_IMM and (i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP)):
                if a < op.imm < a+len(code):
                    continue
                k, width, target = i.imm_offset, i.imm_size, op.imm
            else:
                continue
            check(width == 4, "rel32")
            details.append(dict(offset=i.address+k-a, pc=hex(i.address), dest=hex(target),
                                mnemonic=i.mnemonic, raw=i.bytes.hex()))
    check(pos == a+len(code), "complete decode")
    check([(r["offset"], r["dest"]) for r in details] ==
          [(v["offset"], v["destination"]) for v in expressions], "operand destinations")
    return details


def frame_evidence(t, a, fn):
    record = t.frame(a)
    check(frame(record) == fn["unwind"], "range, CIE, CFA, personality, LSDA and types")
    va = record["lsda_va"]
    result = dict(fde=hex(record["fde"]), cie=hex(record["cie_va"]),
                  lsda=hex(va) if va is not None else None, comparison=frame(record))
    for kind, address in (("fde", record["fde"]), ("cie", record["cie_va"])):
        result[kind+"_raw_sha256"] = sha(t._record_bytes(address))
    if va is not None:
        off = t._offset(".gcc_except_table", va)
        data = t.data[off:off + len(record["lsda"])]
        check(data == record["lsda"], "LSDA with no adjusted type pointers")
        result["lsda_raw_sha256"] = sha(data)
    return result


def reject_alternatives(actual, plan, key):
    rejected = []
    for case in plan["alternatives"]:
        if case["key"] != key:
            continue
        variant = bytearray(actual)
        for at, value in zip(case["offsets"], case["bytes_at_fields"], strict=True):
            variant[at:at+4] = bytes.fromhex(value)
        check(sha(variant) == case["sha256"], "independent counterexample link")
        diff = compare(variant, actual, [])
        changed = set(diff["raw_difference_offsets"])
        ranges = [set(range(k, k+4)) for k in case["offsets"]]
        check(not diff["raw_equal"] and all(changed & block for block in ranges)
              and changed <= set.union(*ranges), "false alternative must change precisely these fields")
        rejected.append(dict(symbol=case["role"], substitute=case["substitute"], comparison=diff))
    # Flip one byte in every relocation field and one non-field byte separately.
    corruptions = [0] + [v["offset"] for v in plan["root_relocations"][key]]
    for at in corruptions:
        changed = bytearray(actual)
        changed[at] ^= 1
        negative = compare(changed, actual, [])
        check(not negative["relocation_qualified"] and negative["raw_difference_offsets"] == [at],
              "corruption detected")
    return dict(wrong_targets=rejected, single_byte_offsets=corruptions)


def evaluate(compiled, bodies, plan, prior):
    t = u.load_target()
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    edges = calls(t, d)
    records, blob = [], b""
    for key, entry in zip(START, prior, strict=True):
        old = entry["row"]
        a, n = START[key], LENGTH[key]
        check(old["start"] == a and t.fdes[a]["end"] == a+n, "full FDE range")
        fn = compiled["functions"][key]
        actual = t.body(a, n)
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "no masks")
        insns = operands(d, a, actual, plan["root_relocations"][key])
        chain = history(old, actual, fn)
        detail = frame_evidence(t, a, fn)
        neg = reject_alternatives(actual, plan, key)
        records.append(dict(id=old["id"], role=key, start=hex(a), end=hex(a+n), length=n,
                            source_offset=len(blob), source_body_sha256=sha(bodies[key]),
                            target_body_sha256=sha(actual), comparison=result, relocations=[],
                            instructions=insns, previous=chain, unwind=detail, controls=neg))
        blob += bodies[key]
        print("PASS", hex(a), key, n, sha(actual), "fields", len(insns),
              "FDE", detail["fde"], "LSDA", detail["lsda"], "prior masks",
              len(chain[0]["fields"]), "prior raw", chain[0]["result"]["raw_equal_bytes"])
    total = sum(len(r["instructions"]) for r in records)
    negatives = sum(len(r["controls"]["wrong_targets"]) for r in records)
    check((len(blob), total, negatives) == (3695, 67, 6), "complete coverage")
    print("PASS", len(edges), "Storage references, 67 predicted fields, 3695/3695 raw, no masks")
    print("PASS 12 switch labels, changed descriptor kind and literal rejected")
    print("PASS 6 wrong bindings, changed 12-cell table, 70 isolated byte flips, short metadata")
    print("LIMIT allocator and external calls verified only through the boundary")
    return blob, dict(node115_sha256=TARGET, compiler_sha256=sha(encode(compiled)),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, storage_references=edges)


def propose(path, prior, result):
    windows, shards = [], {}
    for rec, entry in zip(result["records"], prior, strict=True):
        old, shard = entry["row"], entry["shard"]
        data = (ROOT / shard).read_bytes()
        shards[shard] = sha(data)
        [live] = [r for r in json.loads(data)["windows"] if r["id"] == rec["id"]]
        check(old == live, "only propose against original prior")
        row = {k: live[k] for k in ("id", "label", "component", "target", "start",
                                   "end", "target_body_sha256", "dependency")}
        row.update(source=dict(path=PACKET+"placed.bin", encoding="binary",
                               offset=rec["source_offset"], length=rec["length"],
                               body_sha256=rec["source_body_sha256"]),
                   source_kind="Rust 1.95.0 ThinLTO directory and formatting code linked from disjoint compiler peers and data",
                   boundary_basis="Complete STT_FUNC and node #115 FDE. Three bodies hidden together for operand prediction with independent unwind and unmasked raw comparison.",
                   evidence=PACKET+"comparison.json", prior_candidate=live)
        windows.append(row)
    digests = {PACKET+"comparison.json": sha(encode(result)),
               PACKET+"placed.bin": result["placed_sha256"]}
    payload = dict(prior_shard_sha256=shards, windows=windows, data_windows=[], evidence_sha256=digests)
    path.write_text(json.dumps(payload, indent=2)+"\n")
    print("PASS preserved candidates and ownership", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--positive", type=Path, help="fresh main.rs build directory")
    parser.add_argument("--negative", type=Path, help="fresh short.rs build directory")
    parser.add_argument("--export", type=Path, help="write recomputed evidence to this existing directory")
    parser.add_argument("--propose", type=Path, help="emit replacements before registration")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = compiler(args.positive, args.negative)
    bodies, plan = predict(obj, 0)
    gc.collect()
    check((bodies, plan) == predict(obj, 0xcc), "redaction invariance")
    gc.collect()
    checked_artifact("predictions.json", encode(plan), args.export)
    # Only now compare against the unmodified ELF and preserved historical data.
    prior = json.loads((HERE / "prior.json").read_text())
    blob, result = evaluate(obj, bodies, plan, prior)
    checked_artifact("comparison.json", encode(result), args.export)
    checked_artifact("placed.bin", blob, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
