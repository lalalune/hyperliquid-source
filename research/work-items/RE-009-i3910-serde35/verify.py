"""Check three Storage Serde callees against static node #115, from the repository root."""
import argparse
from collections import Counter
from copy import deepcopy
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
from predict import Search, link, raw

PACKET = "research/work-items/RE-009-i3910-serde35/"
EDGES = "research/work-items/RE-009-i3910-storage-integration/edges.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = {"length": 0x17fbb40, "drop": 0x21d8eb0, "json_owned": 0x21df140}
LENGTH = {"length": 93, "drop": 445, "json_owned": 100}


def checked_artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift " + name)
    print("PASS", name, len(data), sha(data))


def compiler(objects):
    obj = json.loads((HERE / "compiler.json").read_text())
    check(inputs(ROOT) == obj["sources"], "probe and crate source hashes")
    if objects:
        check(encode(extract(objects, ROOT)) == encode(obj), "compiler export")
    log = (HERE / "build.log").read_text().splitlines()
    check(all(r["sha256"] + "  " + r["path"] in log for r in obj["objects"].values()),
          "repeated build object hashes")
    print("PASS", "fresh objects" if objects else "stored compiler capture",
          len(obj["objects"]), "units", len(obj["functions"]), "functions", sha(encode(obj)))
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


def self_references(search, bodies):
    # One local CGU copy already has both recursive self-calls assembled.
    f = search.fn["drop"]
    fewer = search.fn["short_drop"]
    self_only = [v for v in f["fields"] if v[-1] == f["symbol"]]
    check([v[0] for v in self_only] == [189, 203], "self references")
    partial, _ = link(dict(f, fields=self_only), START["drop"], search.bindings)
    check(partial == raw(fewer) and fewer["unwind"] == f["unwind"], "same local recursion")
    a, b = (search.constants[k] for k in ("drop", "short_drop"))
    check(a["signed_cells"] == b["signed_cells"], "switch CGUs")
    more = dict(search.bindings)
    more[b["symbol"]] = more[a["symbol"]]
    check(link(fewer, START["drop"], more)[0] == bodies["drop"], "same final two-CGU placement")
    return dict(local_offsets=[189, 203], assembled_sha256=sha(partial),
                placed_sha256=sha(bodies["drop"]))


def counterexamples(s, plan):
    alias = plan["got"]["usize"]
    [other_fmt] = [int(k, 16) for k in alias["available"] if k != alias["slot"]]
    [other_json] = [slot for slot, to in s.rel.items() if to in s.matches("json_error")
                    and slot != s.bindings[s.symbol["json_error"]]]
    alternatives = [
        ("length", "usize", other_fmt),
        ("drop", "recursive", START["drop"]),
        ("drop", "pair", s.reached["iter_pair"]),
        ("json_owned", "json_error", other_json),
        ("json_owned", "drop", s.reached["iter_drop"])]
    out = []
    for key, role, address in alternatives:
        sym = s.symbol[role]
        check(address != s.bindings[sym], "different witness")
        data, rel = link(s.fn[key], START[key], {**s.bindings, sym: address})
        changed = [w["offset"] for w in rel if w["symbol"] == sym]
        check(changed, "bound field")
        out.append(dict(key=key, role=role, substitute=hex(address), offsets=changed, raw=data.hex()))
    original = s.constants
    s.constants = deepcopy(original)
    s.constants["drop"]["signed_cells"][1][2] += 4
    try:
        s.switch(START["drop"], "drop")
    except ValueError as exc:
        check(str(exc) == "drop table has 0 candidates", "changed table failure")
    else:
        raise ValueError("changed table accepted")
    finally:
        s.constants = original
    return out


def predict(compiled, fill):
    search = Search(hidden(fill), compiled, START)
    bodies, plan = search.run()
    plan["second_drop"] = self_references(search, bodies)
    plan["alternatives"] = counterexamples(search, plan)
    plan["changed_table_candidates"] = 0
    plan["sha256"] = {k: sha(b) for k, b in bodies.items()}
    check(all(len(v) == LENGTH[k] for k, v in bodies.items()), "root sizes")
    search.matches.cache_clear()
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
        code = blob[p["offset"]:p["offset"]+len(actual)]
        check(sha(code) == p["body_sha256"], "historical bytes")
        fields = json.loads((ROOT / ref["path"]).read_text())
        for k in ref["pointer"]:
            fields = fields[k]
        check(all([f["offset"], f.get("kind", f.get("type")), f["addend"]] in
                  [v[:3] for v in fn["fields"]] and f["width"] == 4 for f in fields),
              "historical fields")
        result = compare(code, actual, fields)
        check(result["relocation_qualified"], "prior qualification")
        out.append(dict(path=p["path"], sha256=sha(code), fields=fields, result=result))
        entry = entry.get("prior_candidate")
    check(code == raw(fn), "unlinked historical and new compiler agreement")
    return out


def calls(t, dis):
    counts, result, seen = Counter(), [], set()
    with (ROOT / EDGES).open() as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            if r["target"] not in set(map(hex, START.values())):
                continue
            a, pc, dst = [int(r[k], 16) for k in ("start", "pc", "target")]
            [i] = dis.disasm(t.body(pc, 5), pc)
            check(i.mnemonic == "call" and i.size == 5 and i.operands[0].type == cs.CS_OP_IMM and
                  i.operands[0].imm == dst and int(r["field"], 16) == pc+i.imm_offset and
                  pc not in seen and a <= pc < pc+5 <= t.fdes[a]["end"], "incoming call")
            seen.add(pc)
            counts[a, dst] += 1
            result.append(dict(start=hex(a), pc=hex(pc), target=hex(dst), raw=i.bytes.hex()))
    check(counts == {(0x183e710, START["length"]): 3, (0x1968f20, START["length"]): 3,
                     (0x1fba100, START["drop"]): 10, (0x1fba100, START["json_owned"]): 5},
          "Storage edges")
    return result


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
        diff = compare(raw(case), actual, [])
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
        chain = history(old, actual, compiled["functions"]["short_drop"] if key == "drop" else fn)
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
    check((len(blob), total, negatives) == (638, 25, 5), "complete coverage")
    print("PASS", len(edges), "incoming Storage calls, 25 predicted fields, 638/638 raw, no masks")
    print("PASS 5 incompatible bindings, changed 21-cell table, 28 isolated byte flips")
    print("LIMIT allocator adapter is a size mismatch, no equivalence for allocator or whole binary")
    return blob, dict(node115_sha256=TARGET, compiler_sha256=sha(encode(compiled)),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, storage_calls=edges)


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
                   source_kind="Rust 1.95.0 ThinLTO Serde monomorph linked from disjoint compiler peers and data",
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
    parser.add_argument("--objects", type=Path, help="re-extract compiler input from fresh build")
    parser.add_argument("--export", type=Path, help="write recomputed evidence to this existing directory")
    parser.add_argument("--propose", type=Path, help="emit replacements before registration")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = compiler(args.objects)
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
