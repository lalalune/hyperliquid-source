"""Static RE-009 #3910 four-body check for Linux x86-64 node #115. Run from repository root."""
import argparse
import gc
import json
from pathlib import Path
import re
import sys

import capstone as cs

from project import HERE, START, LENGTH, check, sha, encode, load, raw, tasks, u
from sources import probes, corpus, MODES
from place import Graph, emit, prepare
from frames import predict_frames, compare_frames
from byte_progress import compare

ROOT = Path.cwd()
PACKET = "research/work-items/RE-009-i3910-tokio39/"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def artifact(name, data, folder):
    if folder:
        (folder / name).write_bytes(data)
    else:
        check(data == (HERE / name).read_bytes(), "drift "+name)
    print("PASS", name, len(data), sha(data))


def compiler(args):
    small, main = load(HERE/"probes.json"), load(HERE/"tasks.json")
    if args.tasks:
        check(encode(tasks(args.tasks)) == encode(main), "fresh ET_REL Tokio library")
    if args.probes:
        check(encode(probes(args.probes)) == encode(small), "fresh ET_REL archive probes")
    for name in ("deps", "tasks") + tuple("final"+mode for mode in MODES):
        lines = (HERE / (name+".log")).read_text().splitlines()
        check("host: x86_64-unknown-linux-gnu" in lines and "release: 1.95.0" in lines and
              "LLVM version: 22.1.2" in lines, "toolchain "+name)
        for line in lines:
            if re.fullmatch(r"[0-9a-f]{64}  research/.*", line):
                h, p = line.split("  ")
                path = HERE / p[len(PACKET):] if p.startswith(PACKET) else Path(p)
                check(sha(path.read_bytes()) == h, "Rust source "+p)
    for group, logs in ((main["functions"] | main["descriptors"], ["tasks"]),
                        (small["functions"] | small["members"], ["final"+k for k in MODES])):
        lines = [s for name in logs for s in (HERE / (name+".log")).read_text().splitlines()]
        for f in group.values():
            check(f["unit_sha256"]+"  "+f["unit"] in lines, "emitted unit hash")
    print("PASS", "fresh" if args.tasks else "saved", "Tokio library ET_REL", sha(encode(main)))
    print("PASS", "fresh" if args.probes else "saved", "six probe ET_REL sets", sha(encode(small)))
    return corpus(main, small), small


def hidden(fill, src):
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
        # The loader has parsed the ELF. Remove the index entries and erase
        # each record before either peer search. No root frame is cached.
        f = elf.fdes.pop(a)
        at = elf._offset(".eh_frame", f["fde"])
        size = len(elf._record_bytes(f["fde"]))
        data[at:at+size] = bytes([fill])*size
        if f["lsda"] is not None:
            at = elf._offset(".gcc_except_table", f["lsda"])
            size = len(bytes.fromhex(src["functions"][key]["unwind"]["lsda"]))
            data[at:at+size] = bytes([fill])*size
        check(not any(b < a+n and r["end"] > a for b, r in elf.fdes.items()), "no overlapping FDE")
    elf.data = bytes(data)
    check(not elf._frames, "empty frame cache")
    return elf


def predict(src, fill):
    image = hidden(fill, src)
    bodies, plan = Graph(image, src).run()
    plan["frames"] = predict_frames(image, src)
    check(all(len(v) == LENGTH[k] for k, v in bodies.items()), "root lengths")
    print("PASS hidden", hex(fill), "plan", sha(encode(plan)))
    return bodies, plan


def history(old, actual, fn):
    p, ref = old["source"], old["relocations"]
    code = Path(p["path"]).read_bytes()[p["offset"]:p["offset"]+p["length"]]
    check(p["encoding"] == "binary" and sha(code) == p["body_sha256"] and code == raw(fn),
          "historical unlinked section")
    fields = load(Path(ref["path"]))
    for key in ref["pointer"]:
        fields = fields[key]
    check([[f["offset"], f.get("kind", f.get("type")), f["addend"]] for f in fields] ==
          [r[:3] for r in fn["fields"]], "historical fields")
    result = compare(code, actual, fields)
    check(result["relocation_qualified"] and not result["raw_equal"], "original masked match")
    return dict(path=p["path"], sha256=sha(code), fields=fields, result=result)


def operands(dis, a, code, rows):
    decoded = list(dis.disasm(code, a))
    check(decoded and decoded[-1].address+decoded[-1].size == a+len(code), "complete root decode")
    locations = {}
    for ins in decoded:
        for offset, size in ((ins.imm_offset, ins.imm_size), (ins.disp_offset, ins.disp_size)):
            if size == 4:
                locations[ins.address-a+offset] = ins
    result = []
    for row in rows:
        k, ty, signed = row["offset"], row["kind"], row["signed"]
        ins = locations[k]
        value = int(row["destination"], 16)
        if ty == 22:
            check(ins.mnemonic == "mov" and ins.operands[1].type == cs.CS_OP_IMM and
                  ins.operands[1].imm == signed == value and ins.size == 7, "IE to LE")
        elif ty == 23:
            check(signed == value+row["addend"] and any(x.type == cs.CS_OP_MEM and
                  x.mem.segment == cs.x86.X86_REG_FS and x.mem.disp == signed for x in ins.operands),
                  "local-exec panic count")
        elif ty == 4:
            check(ins.mnemonic in ("call", "jmp") and ins.operands[0].type == cs.CS_OP_IMM and
                  ins.operands[0].imm == value, "direct branch")
        else:
            check(ty in (2, 9) and any(x.type == cs.CS_OP_MEM and x.mem.base == cs.x86.X86_REG_RIP and
                  x.mem.disp == signed and ins.address+ins.size+signed == value for x in ins.operands),
                  "RIP-relative operand")
        result.append(dict(offset=k, pc=hex(ins.address), assembly=ins.mnemonic+" "+ins.op_str,
                           role=row["role"], destination=hex(value)))
    return result


def contracts(elf, plan):
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    # Local ABI observations only. None are inputs to placement.
    checks = dict(
        point=[("lea rdi, [rbx + 0x20]", 2)],
        shutdown=[("lea rax, [rdi + 0x20]", 1)],
        parent=[("lea rdi, [rsp + 0x18]", 2), ("mov edx, 0x3e0", 1),
                ("call qword ptr [rax + 0x18]", 1), ("mov qword ptr [rsp + 0x18], 4", 1)],
        join=[("lea r15, [rbx + 0x38]", 1), ("mov edx, 0x3e8", 2), ("mov esi, 0x480", 2)],
        complete=[("lea r15, [rbx + 0x38]", 1), ("mov edx, 0x3e8", 2), ("mov esi, 0x480", 2)],
        cancel=[("lea r12, [r14 + 0x18]", 1), ("mov edx, 0x3e8", 4),
                ("mov qword ptr [rsp + 0x18], 3", 1)],
        poll=[("cmp rax, 4", 1), ("lea rdi, [rbx + 0x330]", 2), ("lea rdi, [rbx + 0x378]", 1),
              ("lea rdi, [rbx + 0x390]", 1), ("add rbx, 0x3a8", 1),
              ("lea r15, [rdi + 0x28]", 1), ("lea r13, [r15 + 0x28]", 1)])
    result = {}
    for role, expected in checks.items():
        a = START[role] if role in START else int(plan["shapes"][role]["compatible"][0], 16)
        rows = list(d.disasm_lite(elf.body(a, elf.fdes[a]["end"]-a), a))
        result[role] = {}
        for text, count in expected:
            pcs = [hex(p) for p, _, op, args in rows if op+" "+args == text]
            check(len(pcs) == count, "caller evidence "+role+" "+text)
            result[role][text] = pcs
    return result


def frame_evidence(elf, a, fn, plan):
    f = elf.frame(a)
    view = {k: list(v) if isinstance(v, tuple) else v.hex() if isinstance(v, bytes) else v
            for k, v in f.items() if k in u.FIELDS}
    check(view == fn["unwind"], "complete compiler unwind")
    placement = compare_frames(elf, a, view, plan)
    check(placement["unique_before_comparison"], "unique adjacent FDE and LSDA")
    expected = bytes.fromhex(view["lsda"])
    p = elf._offset(".gcc_except_table", f["lsda_va"])
    actual = elf.data[p:p+len(expected)]
    lsda = compare(expected, actual, [])
    check(lsda["raw_equal"] and f["lsda"] == actual, "raw LSDA")
    record = elf._record_bytes(f["fde"])
    for body, pos in ((actual, 0), (record, 17)):
        wrong = bytearray(body)
        wrong[pos] ^= 1
        check(compare(wrong, body, [])["non_relocation_difference_offsets"] == [pos], "unwind negative")
    return dict(fde=hex(f["fde"]), cie=hex(f["cie_va"]), lsda=hex(f["lsda_va"]),
                fde_raw_sha256=sha(record), lsda_raw_sha256=sha(actual), lsda_comparison=lsda,
                comparison=view, placement=placement, mutated_fde=17, mutated_lsda=0)


def negatives(a, actual, fn, fields, plan):
    wrong = []
    for idx, row in enumerate(fields):
        for choice in plan["alternatives"].get(row["role"], []):
            alt = [dict(r) for r in fields]
            alt[idx]["destination"] = choice
            bad = emit(a, prepare(fn), alt)
            result = compare(bad, actual, [])
            diff = result["non_relocation_difference_offsets"]
            k = row["offset"]
            check(not result["relocation_qualified"] and diff and
                  set(diff) <= set(range(k, k+4)), "alternate reference")
            wrong.append(dict(offset=k, alternative=choice, difference=diff))
    # Includes every four-byte field, the rewritten TLS opcodes, and each ordinary byte.
    for k in range(len(actual)):
        bad = bytearray(actual)
        bad[k] ^= 1
        check(compare(bad, actual, [])["non_relocation_difference_offsets"] == [k], "single-byte control")
    return dict(wrong_targets=wrong, one_bit_mutations=len(actual))


def controls(small, src, plan, elf):
    obj = small["members"]["string_cancel"]
    real = src["functions"]["cancel"]
    check([v[:3] for v in obj["fields"]] == [v[:3] for v in real["fields"]], "alternate layout")
    bad = emit(START["cancel"], prepare(obj), [dict(f) for f in plan["root_relocations"]["cancel"]])
    result = compare(bad, elf.body(START["cancel"], len(bad)), [])
    check(result["raw_difference_offsets"] == [201] and bad[201] == 1 and raw(real)[201] == 3,
          "wrong equal-size cancellation variant")
    spans = {}
    for short, peer in (("model_stage", "stage"), ("body", "block")):
        here, full = raw(small["members"][short]), raw(src["templates"][peer])
        check(len(here) != len(full), "retain distinct compiler helper")
        spans[short] = dict(size=len(here), sha256=sha(here), peer=peer,
                            peer_size=len(full), peer_sha256=sha(full))
    return dict(buffer_cancel=result, differing_tag=[1, 3], helper_disagreements=spans)


def evaluate(small, src, bodies, plan, prior):
    elf = u.load_target()
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    records, blob = [], b""
    for key, entry in zip(START, prior, strict=True):
        old = entry["row"]
        a, n = START[key], LENGTH[key]
        check(old["start"] == a and old["end"] == elf.fdes[a]["end"] == a+n, "complete FDE")
        fn = src["functions"][key]
        actual = elf.body(a, n)
        check(sha(actual) == old["target_body_sha256"], "target body digest")
        result = compare(bodies[key], actual, [])
        check(result["raw_equal"] and result["relocation_bytes"] == 0, "no masks")
        rows = plan["root_relocations"][key]
        fields = operands(d, a, actual, rows)
        chain = history(old, actual, fn)
        detail = frame_evidence(elf, a, fn, plan["frames"][key])
        neg = negatives(a, actual, fn, rows, plan)
        records.append(dict(id=old["id"], role=key, start=hex(a), end=hex(a+n), length=n,
                            source_offset=len(blob), source_body_sha256=sha(bodies[key]),
                            target_body_sha256=sha(actual), comparison=result, relocations=[],
                            instructions=fields, previous=[chain], unwind=detail, controls=neg))
        blob += bodies[key]
        print("PASS", hex(a), key, n, sha(actual), "fields", len(fields),
              "FDE", detail["fde"], "LSDA", detail["lsda"], "previous raw", chain["result"]["raw_equal_bytes"])
    total = sum(len(r["instructions"]) for r in records)
    alternatives = sum(len(r["controls"]["wrong_targets"]) for r in records)
    before = sum(r["previous"][0]["result"]["raw_equal_bytes"] for r in records)
    mask_bytes = sum(r["previous"][0]["result"]["relocation_bytes"] for r in records)
    check((len(blob), total, before, mask_bytes) == (3025, 115, 2560, 469), "combined comparison")
    abi = contracts(elf, plan)
    trials = controls(small, src, plan, elf)
    print("PASS 4 direct Storage calls and one indirect slot. 115 signed fields, 3025/3025 raw, no masks")
    print("PASS previous raw 2560/3025, 469 masked bytes including 3 initial-exec relaxations")
    print("PASS 4 unique FDEs and 4 LSDAs from independent adjacent gaps")
    print("PASS 8 exact literals, 8 Tokio Locations by suffix and coordinates. 3 lines agree in 1.52.3")
    print("PASS", alternatives, "wrong links, 3025 single-byte mutations, 8 unwind mutations, wrong output tag")
    print("LIMIT separate compiler shapes. Local Stage 200 vs 236 and BlockBody 430 vs 429")
    return blob, dict(node115_sha256=TARGET, tasks_sha256=sha((HERE/"tasks.json").read_bytes()),
                      probes_sha256=sha((HERE/"probes.json").read_bytes()),
                      predictions_sha256=sha(encode(plan)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                      placed_sha256=sha(blob), records=records, argument_sites=abi, compiler_controls=trials)


def propose(path, prior, result):
    windows, shards = [], {}
    for rec, entry in zip(result["records"], prior, strict=True):
        old, shard = entry["row"], entry["shard"]
        data = Path(shard).read_bytes()
        shards[shard] = sha(data)
        [live] = [r for r in json.loads(data)["windows"] if r["id"] == rec["id"]]
        check(old == live, "only propose against original prior")
        row = {k: v for k, v in live.items() if k not in
               ("source", "source_kind", "boundary_basis", "evidence", "relocations")}
        row.update(source=dict(path=PACKET+"placed.bin", encoding="binary",
                               offset=rec["source_offset"], length=rec["length"],
                               body_sha256=rec["source_body_sha256"]),
                   source_kind="Rust 1.95.0 ThinLTO archive Poll" if rec["role"] == "poll" else
                               "Rust 1.95.0 ThinLTO Tokio 1.53.1 generic task specialization",
                   boundary_basis="Full STT_FUNC and node #115 FDE. Four bodies hidden together for disjoint reference placement and unique adjacent FDE and LSDA comparison. No masks.",
                   evidence=PACKET+"comparison.json", prior_candidate=live)
        windows.append(row)
    digests = {PACKET+"comparison.json": sha(encode(result)), PACKET+"placed.bin": result["placed_sha256"]}
    payload = dict(prior_shard_sha256=shards, windows=windows, data_windows=[], evidence_sha256=digests)
    path.write_text(json.dumps(payload, indent=2)+"\n")
    print("PASS preserved candidates and ownership", len(windows), sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--tasks", type=Path, help="census.sh output directory")
    parser.add_argument("--probes", type=Path, help="parent of all finalMODE directories")
    parser.add_argument("--export", type=Path, help="write evidence in an existing directory")
    parser.add_argument("--propose", type=Path, help="write sidecar against original registry")
    args = parser.parse_args()
    print("Linux node #115", TARGET, "Python", sys.version.split()[0], "Capstone", cs.__version__)
    src, obj = compiler(args)
    bodies, plan = predict(src, 0)
    gc.collect()
    check((bodies, plan) == predict(src, 0xcc), "redaction invariance")
    gc.collect()
    artifact("predictions.json", encode(plan), args.export)
    prior = load(HERE / "prior.json")
    blob, result = evaluate(obj, src, bodies, plan, prior)
    artifact("comparison.json", encode(result), args.export)
    artifact("placed.bin", blob, args.export)
    if args.propose:
        propose(args.propose, prior, result)


if __name__ == "__main__":
    main()
