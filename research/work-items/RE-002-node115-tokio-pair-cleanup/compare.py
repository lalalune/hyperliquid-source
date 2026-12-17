"""RE-002 #3929. Rebuild five two-field drop shapes on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import re
from pathlib import Path
import struct
import subprocess

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


def field(body, u, p):
    return struct.unpack_from("<i", body, p)[0]+u+p+4


def output(args, files):
    for name, content in files.items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = vt.get(HERE/name, "10bc647d41915d63bed67c297ddd23fbb8c3b6bbab26c357ed6c82d0f7808e96")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))



# Byte lengths include each callback word. The negative splits stay outside bodies.bin.
WIDTHS = {160: 152, 176: 128, 240: 64, 376: 56, 512: 1296}
CONTROLS = {224: 80, 168: 136}
OLD = "898565402bcc761a3e9b888db926d8b19505bd5978aa6e3ccd2434d904d0bf3e"


def classify(symbol):
    match = re.search(r"drop_in_place\$LT\$pair115\.\.Pair\$LT\$(\d+)_usize\$C\$(\d+)_usize", symbol)
    if match:
        a, b = (8*(int(s)+1) for s in match.groups())
        assert {**WIDTHS, **CONTROLS}[a] == b
        return a
    return None


def inspect(root, control):
    exe = vt.Image(root/"pair115")
    result = {}
    local = dict(executable_sha256=exe.sha, objects=[])
    for obj, code in vt.objects([root/"pair115.o"], classify):
        width = obj["family"]
        assert width not in result
        assert len(code) == (63 if control else 66)
        rel = obj["relocations"]
        assert [f["kind"] for f in rel] == [4, 4, 4, 4, 9]
        assert [f["offset"] for f in rel] == ([11,30,45,53,59] if control else [8,30,48,56,62])
        assert rel[1]["symbol"] == rel[2]["symbol"]
        assert (rel[1]["symbol"] == rel[0]["symbol"]) == control
        assert rel[3]["symbol"] == "_Unwind_Resume" and "panic_in_cleanup" in rel[4]["symbol"]
        u, = [u for u, names in exe.names.items() if obj["symbol"] in names]
        body = exe.body(u)
        assert vt.compare(code, body, rel)["relocation_qualified"]
        refs = [field(body, u, f["offset"]) for f in rel]
        for f, dest in zip(rel[:3], refs[:3]):
            assert f["symbol"].removeprefix(".text.") in exe.names[dest]
        assert refs[1] == refs[2] and (refs[1] == refs[0]) == control
        assert rel[4]["symbol"] in exe.names[exe.rel[refs[4]]]
        local["objects"].append(dict(**obj, compiled_sha256=vt.digest(code), linked_sha256=vt.digest(body),
                                     linked_address=u, local_references=refs))
        result[width] = (code, body, vt.bare(rel))
    assert set(result) == WIDTHS.keys() | CONTROLS.keys()
    return result, local


def witnesses(target, items, sources):
    """Check disjoint callers. Only compare observed operands, never use them in the build."""
    result = {}
    base = items/"RE-001-node115-foundation-pair-vec-drop-variants"
    meta = json.loads(vt.get(base/"bodies.json", "35f9c3aeebcee7d03cf826c81051f7775148037532e0fe542005a1b96647da23"))
    packed = vt.get(base/"bodies.bin", "28fbb9116beae367459656437a582fe34565ca833bdc9f428c764dc2d64e4aae")

    def source(kind, split, total):
        row, = [r for r in meta["bodies"] if r["kind"] == kind and r["a_words"]*8 == split
                and r["element_size"] == total and r["b_unwinds"] == 1]
        pos = row["offset"]
        body = packed[pos:pos+row["length"]]
        assert vt.digest(body) == row["body_sha256"]
        return row, body

    for split, caller in [(176, 0x23021d0), (240, 0x2306530), (376, 0x2dff7b0)]:
        stride = split+WIDTHS[split]
        vec, outer = source("vec_drop", split, stride)
        elem, element = source("elem_drop", split, stride)
        assert sources[split][0] == element and sources[split][2] == vt.bare(elem["relocations"])
        assert vec["relocations"][5]["symbol"] == ".text."+elem["symbol"]
        assert [vec["relocations"][i]["symbol"] for i in (0,1,3)] == [
            f["symbol"] for f in elem["relocations"][:3]]
        code = target.body(caller)
        check = vt.compare(outer, code, vec["relocations"])
        assert len(code) == 241 and check["relocation_qualified"]
        refs = [field(code, caller, off) for off in (48, 67, 139, 192, 231, 237)]
        assert refs[1] == refs[2] != refs[0]
        result[refs[3]] = dict(caller=caller, caller_sha256=vt.digest(code), split=split, stride=stride,
                               expected_fields=refs[:3]+refs[4:], caller_comparison=check,
                               caller_source_sha256=vt.digest(outer))

    def expect(caller, steps):
        code = target.body(caller)
        md = vt.capstone.Cs(vt.capstone.CS_ARCH_X86, vt.capstone.CS_MODE_64)
        instructions = {i.address-caller: i.mnemonic+" "+i.op_str for i in md.disasm(code, caller)}
        for p, text in steps.items():
            assert instructions[p] == text, (p, text, instructions[p])
        return dict(caller=caller, caller_sha256=vt.digest(code), instructions=steps)

    # Two headers and their contiguous tails copied onto the same stack object
    # passed to the unwind cleanup. The following normal path uses the two widths.
    tcp = expect(0x2cc1120, {
        0x425c: "lea rdi, [rsp + 0x1448]", 0x426c: "mov edx, 0x98", 0x4271: "call rbx",
        0x4273: "lea rdi, [rsp + 0x14e8]", 0x4283: "mov edx, 0x90", 0x4288: "call rbx",
        0x428a: "mov qword ptr [rsp + 0x1440], r15", 0x4292: "mov qword ptr [rsp + 0x14e0], r14",
        0x45df: "mov edx, 0xa0", 0x45fe: "mov edx, 0x98", 0x4614: "mov edx, 0x138",
        0x6a43: "lea rdi, [rsp + 0x1440]", 0x6a4b: "call 0x2c83890",
        0x6adb: "call 0x2c9d280", 0x6afc: "call 0x2c9d340"})
    assert 0x14e0-0x1440 == 8+0x98 == 160 and WIDTHS[160] == 8+0x90
    result[0x2c83890] = dict(**tcp, split=160, stride=0x138, expected_fields=[0x2c9d340, 0x2c9d280, 0x2c9d280])
    slot = expect(0x38b4bf0, {
        26: "lea rdi, [rsp + 8]", 38: "mov edx, 0x200", 46: "call r12",
        49: "lea rdi, [rsp + 0x208]", 57: "mov edx, 0x510", 65: "call r12",
        68: "mov edi, 0x710", 87: "lea rsi, [rsp + 8]", 92: "mov edx, 0x710",
        160: "lea rdi, [rsp + 8]", 165: "call 0x38fd270"})
    assert WIDTHS[512] == 0x510 and 0x208-8 == 512
    result[0x38fd270] = dict(**slot, split=512, stride=0x710, expected_fields=[])
    assert len(result) == len(WIDTHS)
    return result


def collect(args):
    vt.get(HERE/"pair115.rs", "c0fea38d2c3068c8fe0b826061cb237a93b367f68f38095aba2db0b31b352409")
    vt.get(HERE/"build.sh", "8494aa3a99b6a8acbe03d3e5e4e903a36a11a28d2b19321acd1b6faf8d096fca")
    if args.build:
        subprocess.run(["sh", HERE/"build.sh", args.target_dir], check=True)
    sources, local = inspect(args.target_dir, False)
    rejected, local["control"] = inspect(args.target_dir/"control", True)
    local["comparisons"] = []
    packed = b"".join(sources[s][0] for s in WIDTHS)
    assert len(packed) == 330 and len({b for b, _, _ in sources.values()}) == 7
    items = args.input_root/ITEMS
    base = items/"RE-002-i3929-harness-same-extent-census"
    history = json.loads(vt.get(base/"census.json", "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    old = vt.get(base/"bodies.bin", "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    group = [q for q in history["records"] if q["source_body_sha256"] == OLD]
    cohort = [q for q in group if not q["relocation_qualified"]]
    assert len(group) == 28 and len(cohort) == 19
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    for q in group:
        if q["relocation_qualified"]:
            native = target.body(q["start"])
            assert vt.digest(native) == q["target_body_sha256"]
            assert [s for s, (b, _, rel) in sources.items() if vt.compare(b, native, rel)["relocation_qualified"]] == [224]
    callers = witnesses(target, items, sources)
    active, withheld, vectors = [], [], set()
    for prior in cohort:
        u = prior["start"]
        native = target.body(u)
        assert len(native) == 66 and u+len(native) == prior["end"]
        assert vt.digest(native) == prior["target_body_sha256"]
        pos = prior["source_offset"]
        assert old[pos:pos+66] == sources[224][0]
        assert all(rel == prior["relocations"] for _, _, rel in sources.values())
        checks = {s: vt.compare(b, native, rel) for s, (b, _, rel) in sources.items()}
        split, = [s for s, check in checks.items() if check["relocation_qualified"]]
        assert split in WIDTHS
        src, linked, fields = sources[split]
        assert len(rejected[split][0]) != len(native)
        before, current = checks[224], checks[split]
        assert before["raw_equal_bytes"] == prior["raw_equal_bytes"]
        assert before["non_relocation_difference_offsets"] == ([15,40] if split<256 else [15,16,40,41])
        assert current["equal_non_relocation_bytes"] == 46 and not current["raw_equal"]
        vt.negative_controls(src, native, fields)
        link_check = vt.compare(linked, native, fields)
        assert link_check["relocation_qualified"] and not link_check["raw_equal"]
        local["comparisons"].append(dict(id=prior["id"], comparison=link_check))
        refs = [field(native, u, f["offset"]) for f in fields]
        assert refs[1] == refs[2] != refs[0] and refs[3:] == [0x63f0a50, 0x64df4c0]
        assert tuple(refs) not in vectors
        vectors.add(tuple(refs))
        callees = [dict(address=v, length=len(target.body(v)), sha256=vt.digest(target.body(v))) for v in refs[:2]]
        row = dict(id=prior["id"], start=u, end=target.frames[u], length=66, split=split,
                   target_body_sha256=vt.digest(native), relocations=fields, target_operands=refs,
                   target_callees=callees, source_body_sha256=vt.digest(src), comparison=current,
                   prior_source_sha256=OLD, prior_symbol=prior["source_symbol"], prior_comparison=before,
                   other_splits={k:v for k,v in checks.items() if k not in (224,split)})
        if u in callers:
            witness = callers[u]
            assert witness["split"] == split and witness["stride"] == split+WIDTHS[split]
            expected = witness["expected_fields"]
            assert expected == refs[:len(expected)]
            row.update(source_offset=66*list(WIDTHS).index(split), witness=witness)
            active.append(row)
        else:
            withheld.append(row)
    assert len(active) == 5 and len(withheld) == 14
    assert {r["split"] for r in active} == set(WIDTHS)
    for r in active:
        print(hex(r["start"]), r["split"], "+", WIDTHS[r["split"]], "caller", hex(r["witness"]["caller"]),
              "raw", r["prior_comparison"]["raw_equal_bytes"], "to", r["comparison"]["raw_equal_bytes"],
              "of 66, unresolved operands", [hex(p) for p in r["target_operands"]])
    for name, rows in (("active", active), ("withheld", withheld)):
        print(name, len(rows), "FDEs", 66*len(rows), "bytes, prior", sum(r["prior_comparison"]["raw_equal_bytes"] for r in rows),
              "new", sum(r["comparison"]["raw_equal_bytes"] for r in rows))
    print("Original 224 split retained on all nine previously qualified controls.")
    print("Rejected 19 x 46 literal flips, 19 x 5 dropped fields, 19 x 6 wrong splits, 19 short controls.")
    print("No complete raw matches. Five distinct sources, one destination vector each.")
    proof = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(packed), records=active, withheld=withheld)
    return {"bodies.bin": packed, "records.json": proof, "local.json": local}


if __name__ == "__main__":
    main()
