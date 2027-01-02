"""Check four Storage map dependencies against static node #115, from the repository root."""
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
from capture import check, encode, extract, frame, sha
from predict import Search, normalized
from capture import raw, supplement, JEM

PACKET = "research/work-items/RE-009-i3910-maps36/"
EDGES = "research/work-items/RE-009-i3910-storage-integration/edges.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = {"properties": 0x16956d0, "families": 0x5c40c00, "snapshot": 0x2829d50,
         "archive": 0x1896930}
LENGTH = {"properties": 206, "families": 255, "snapshot": 194, "archive": 297}


def checked_artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift " + name)
    print("PASS", name, len(data), sha(data))


def compiler(args, obj):
    funcs = obj["functions"]
    refreshed = supplement(ROOT, funcs)
    for k, v in refreshed.items():
        check(obj[k] == v, "independent earlier compiler capture "+k)
    variants = [(list(funcs.values()) + [obj["controls"]["tuple_wrapper"]], "positive"),
                ([obj["controls"][k] for k in ("local_properties", "local_families")], "negative"),
                ([obj["alternate_snapshot"]], "convert")]
    for rows, key in variants:
        lines = (HERE / (key+".log")).read_text().splitlines()
        check(all(r["unit"]["sha256"]+"  "+r["unit"]["file"] in lines for r in rows),
              "emitted unit hash "+key)
        if key != "convert":
            paths = [HERE/"maps.rs", HERE/"adapter.rs" if key == "positive" else ROOT/JEM]
            for path in paths:
                check(any(s.startswith(sha(path.read_bytes())+"  ") and s.endswith("/"+path.name)
                          for s in lines), "compiler source "+path.name)
    builds = (args.positive, args.negative, args.convert)
    check(all(builds) or not any(builds), "provide all three build directories")
    if all(builds):
        check(encode(extract(*builds, ROOT)) == encode(obj), "compiler capture")
    print("PASS", "fresh maps and selector ET_REL" if all(builds) else "saved ET_REL",
          "plus typed decode-full and library captures", sha(encode(obj)))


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


def arguments(dis, t, a, pc, dst):
    # Record local instruction facts. For landing-pad paths we make no
    # assumption about register values before these instructions.
    steps = list(dis.disasm(t.body(a, pc-a), a))
    finish = steps[-1]
    check(finish.address+finish.size == pc and finish.mnemonic in ("lea", "mov")
          and finish.operands[0].reg == cs.x86.X86_REG_RDI, "pointer assignment before call")
    tail = steps[-1:]
    source = finish.operands[1]
    if dst == START["families"]:
        tail = steps[-3:]
        save, at, passed = tail
        check(pc == a+19 and save.mnemonic == passed.mnemonic == "mov"
              and at.mnemonic == "lea" and save.op_str in ("rbx, qword ptr [rdi]", "rbx, rdi")
              and passed.op_str == "rdi, r15", "family owner setup")
        own = at.operands[1].mem
        check(at.operands[0].reg == cs.x86.X86_REG_R15 and not own.index and
              own.disp in (0x38, 0x48), "family map field")
        indirect = save.operands[1].type == cs.CS_OP_MEM
        check(own.base == (cs.x86.X86_REG_RBX if indirect else cs.x86.X86_REG_RDI),
              "family map base")
        expression = ("*entry_rdi" if indirect else "entry_rdi")+"+"+hex(own.disp)
    elif finish.mnemonic == "lea":
        mem = source.mem
        check(mem.base == cs.x86.X86_REG_RSP and not mem.index, "stack temporary")
        expression = "rsp+"+hex(mem.disp)
    elif source.type == cs.CS_OP_MEM:
        check(a == 0x2702d20 and finish.op_str == "rdi, qword ptr [rsp + 8]",
              "snapshot iterator argument")
        [spill] = [v for v in steps if v.op_str == "qword ptr [rsp + 8], rdi"
                   and v.mnemonic == "mov"]
        tail = [spill, finish]
        expression = "load(rsp+0x8)"
    else:
        tail = steps[-2:]
        prev = tail[0]
        reg = source.reg
        if prev.mnemonic == "add":
            check(prev.operands[0].reg == reg and prev.operands[1].type == cs.CS_OP_IMM and
                  prev.operands[1].imm == (0x3a8 if dst == START["archive"] else 8),
                  "cleanup field displacement")
            expression = finish.reg_name(reg)+"_before_add+"+hex(prev.operands[1].imm)
        else:
            check(dst == START["properties"] and prev.mnemonic == "lea"
                  and prev.operands[1].mem.base == reg and prev.operands[1].mem.disp == 32,
                  "nested property iteration")
            expression = finish.reg_name(reg)+" (next at +0x20)"
    return dict(expression=expression,
                instructions=[dict(pc=hex(v.address), raw=v.bytes.hex(), op=v.mnemonic+" "+v.op_str)
                              for v in tail])


def calls(t, dis):
    counts, result, seen, boundaries = Counter(), [], set(), {}
    with (ROOT / EDGES).open() as stream:
        for r in csv.DictReader(stream, delimiter=chr(9)):
            if r["target"] not in set(map(hex, START.values())):
                continue
            a, pc, dst = [int(r[k], 16) for k in ("start", "pc", "target")]
            if a not in boundaries:
                data = t.body(a, t.fdes[a]["end"]-a)
                boundaries[a] = {ip for ip, n, op, args in dis.disasm_lite(data, a)}
            [i] = dis.disasm(t.body(pc, 5), pc)
            check(pc in boundaries[a] and pc not in seen and pc+5 <= t.fdes[a]["end"]
                  and i.mnemonic == r["instruction"] == "call" and i.size == 5 and
                  i.imm_size == 4 and pc+i.imm_offset == int(r["field"], 16) and
                  i.operands[0].type == cs.CS_OP_IMM and
                  i.operands[0].imm == dst == int(r["address"], 16), "Storage caller")
            seen.add(pc)
            counts[dst] += 1
            result.append(dict(start=hex(a), pc=hex(pc), target=hex(dst),
                               rdi=arguments(dis, t, a, pc, dst), raw=i.bytes.hex()))
    check(counts == {START[k]: n for k, n in zip(START, [7, 6, 6, 4], strict=True)},
          "Storage callers")
    expected = {
        "properties": ["rsp+0x38", "rsp+0x80", "rsp+0x80", "rbx_before_add+0x8",
                       "rbx (next at +0x20)", "r14 (next at +0x20)", "r15 (next at +0x20)"],
        "families": ["entry_rdi+0x38"]*3+["entry_rdi+0x48"]*2+["*entry_rdi+0x48"],
        "snapshot": ["rsp+0x28"]*4+["load(rsp+0x8)"]*2,
        "archive": ["rsp+0x10", "rsp+0x610", "rsp+0x1b0", "rbx_before_add+0x3a8"]}
    for role, expressions in expected.items():
        check(Counter(expressions) == Counter(r["rdi"]["expression"] for r in result
              if r["target"] == hex(START[role])), "argument contract "+role)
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
    actual = frame(record)
    expected = fn["unwind"]
    delta = (len(actual["cfa"])-len(expected["cfa"]))//2
    check(normalized(actual) == normalized(expected) and
          delta == (-4 if a == START["snapshot"] else 0), "unwind mismatch")
    va = record["lsda_va"]
    result = dict(cfa_padding_delta=delta, fde=hex(record["fde"]), cie=hex(record["cie_va"]),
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


def controls(compiled):
    f = compiled["functions"]
    mismatches = {}
    for source, role, expected in (("local_properties", "properties", 207),
                                   ("local_families", "families", 252),
                                   ("tuple_wrapper", "snapshot", 194)):
        alternate = compiled["controls"][source]
        alt, main = raw(alternate), raw(f[role])
        diff = [i for i, (a, b) in enumerate(zip(main, alt)) if a != b]
        check(len(alt) == expected and alt != main, "compiler negative "+source)
        if role == "snapshot":
            check(diff == list(range(41, 48)), "tuple wrapper fails to advance to payload")
        else:
            check(any(kind == 4 and s == "_rjem_je_sdallocx" for off, kind, add, s
                      in alternate["fields"]), "direct allocator variant")
        mismatches[source] = dict(role=role, size=len(alt), sha256=sha(alt), differing_prefix=diff)
    return mismatches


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
        fn = compiled["archive"] if key == "archive" else compiled["functions"][key]
        actual = t.body(a, n)
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "no masks")
        insns = operands(d, a, actual, plan["root_relocations"][key])
        chain = history(old, actual, fn)
        detail = frame_evidence(t, a, fn)
        if key == "snapshot":
            alt = compiled["alternate_snapshot"]
            check(raw(alt) == raw(fn) and alt["unwind"] == detail["comparison"],
                  "three-unit independent snapshot byte and unwind check")
            detail["alternate_exact"] = alt["unit"]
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
    check((len(blob), total, negatives) == (952, 21, 18), "complete coverage")
    print("PASS", len(edges), "Storage references and argument setups, 21 predicted fields, 952/952 raw, no masks")
    print("PASS same 194 snapshot bytes and exact FDE from 3 CGUs, 4 extra nop bytes in 16 CGUs")
    print("PASS 18 incompatible template alternatives, 25 byte flips, 3 incompatible Rust variants")
    print("LIMIT snapshot ownership model, native allocator slots and archive compiler export only")
    return blob, dict(node115_sha256=TARGET, compiler_sha256=sha(encode(compiled)),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, storage_references=edges, compiler_controls=controls(compiled))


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
                   source_kind="Rust 1.95.0 ThinLTO map and iterator sections linked from disjoint compiler users",
                   boundary_basis="Complete STT_FUNC and node #115 FDE. Four bodies hidden together for operand prediction with independent unwind and unmasked raw comparison.",
                   evidence=PACKET+"comparison.json", prior_candidate=live)
        windows.append(row)
    digests = {PACKET+"comparison.json": sha(encode(result)),
               PACKET+"placed.bin": result["placed_sha256"]}
    payload = dict(prior_shard_sha256=shards, windows=windows, data_windows=[], evidence_sha256=digests)
    path.write_text(json.dumps(payload, indent=2)+"\n")
    print("PASS preserved candidates and ownership", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--positive", type=Path, help="maps and selector objects")
    parser.add_argument("--negative", type=Path, help="local allocator control objects")
    parser.add_argument("--convert", type=Path, help="three-CGU converter objects")
    parser.add_argument("--export", type=Path, help="write recomputed evidence to this existing directory")
    parser.add_argument("--propose", type=Path, help="emit replacements before registration")
    args = parser.parse_args()
    print("node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    obj = json.loads((HERE / "compiler.json").read_bytes())
    bodies, plan = predict(obj, 0)
    gc.collect()
    check((bodies, plan) == predict(obj, 0xcc), "redaction invariance")
    gc.collect()
    checked_artifact("predictions.json", encode(plan), args.export)
    # Only now compare against the unmodified ELF and preserved historical data.
    compiler(args, obj)
    prior = json.loads((HERE / "prior.json").read_text())
    blob, result = evaluate(obj, bodies, plan, prior)
    checked_artifact("comparison.json", encode(result), args.export)
    checked_artifact("placed.bin", blob, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
