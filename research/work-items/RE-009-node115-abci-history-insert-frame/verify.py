"""RE-009 node #115, history insert. Diagnose an extent mismatch without padding or trimming."""
import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
sys.path.insert(0, str(ITEMS / "RE-009-node115-abci-round-outcome-map"))
import record as r
from record import require, sha

VA = 0x2DBE650
MAP = ITEMS / "RE-001-node115-foundation-l1map-insert-calls/src/l1_map"
CALLS = {
    0x2373100: "SpecFromIter", 0x247C020: "btree..map..BTreeMap",
    0x24CAB80: "16binary_search_by", 0x23ADF90: "BTreeMap",
    0x24BEFA0: "10insert_mut", 0x24FED70: "vec_deque..VecDeque",
    0x26D6650: "VacantEntry", 0x2DFF370: "drop_in_place$LT$main..Entry",
    0x24398E0: "drop_in_place$LT$main..Entry",
}
FRAME = {
    0x2DBE65A: ("sub", "rsp, 0xf8", "rsp, 0xd8"),
    0x2DBE9E0: ("lea", "rdi, [rsp + 0xd8]", "rdi, [rsp + 0x10]"),
    0x2DBE9F7: ("cmp", "qword ptr [rsp + 0xd8], 0", "qword ptr [rsp + 0x10], 0"),
    0x2DBE9FF: ("mov", "r14, qword ptr [rsp + 0xe0]", "r14, qword ptr [rsp + 0x18]"),
    0x2DBEA04: ("mov", "rax, qword ptr [rsp + 0xe8]", "rax, qword ptr [rsp + 0x20]"),
    0x2DBEA19: ("add", "rsp, 0xf8", "rsp, 0xd8"),
}


def build(out, threshold=64, vacant=None):
    src = out / "base/src"
    src.mkdir(parents=True)
    shutil.copy(HERE / "main.rs", src)
    shutil.copy(r.PROBE / "alloc.rs", src)
    shutil.copytree(MAP, src / "l1_map")
    if vacant is not None:
        entry = src / "l1_map/entry.rs"
        prefix, sep, _ = entry.read_text(encoding="utf-8").partition("impl<'a, K: Ord, V> VacantEntry")
        require(sep and vacant.read_text(encoding="utf-8").startswith(sep), "vacant implementation")
        entry.write_text(prefix + vacant.read_text(encoding="utf-8"), encoding="utf-8")
    module = src / "l1_map/mod.rs"
    code = module.read_text(encoding="utf-8")
    require(code.count("THRESHOLD: usize = 64;") == 1, "threshold")
    module.write_text(code.replace("THRESHOLD: usize = 64;", f"THRESHOLD: usize = {threshold};"), encoding="utf-8")
    d = out / "objects"
    r.build(src / "main.rs", d, ["-Ccodegen-units=256", "-Clto=thin",
                                 f"--remap-path-prefix={src.parent}=base"])
    unit, = r.functions(d, "L1Map$LT$K$C$V$GT$6insert17h")
    return unit, d


def bindings(t, dst, fields, folder):
    decoded = r.operands(t.disassemble(VA, dst), VA, VA + len(dst))
    require(len(decoded) == len(fields) == 21, "operand count")
    refs = []
    for (field, name, _), (off, (ins, va)) in zip(fields, sorted(decoded.items())):
        row = dict(source=field, symbol=name, target_offset=off, site=hex(ins.address),
                   target=hex(va), bytes=ins.bytes.hex())
        if field["kind"] == 2:
            raw, = [p.read_bytes() for p in folder.glob("*.o") if name.encode() in p.read_bytes()
                    and name in r.LocalData(p.read_bytes()).named]
            obj = r.LocalData(raw)
            idx, v, _ = obj.named[name]
            row["constant"] = r.constant(obj, idx, v, t, va)
            require((va, row["constant"]) in ((0x5EE15F, "Out of bounds access"),
                    (0x642FAF0, "base/src/l1_map/entry.rs:64:17")), row)
        elif field["kind"] == 9:
            slot, token = {**r.GOT, 0x64DF770: (0x1680BD0, "expect_failed")}[va]
            require(token in name and t.relative[va] == slot, row)
            row["destination"] = hex(slot)
        elif va == 0x63F0A50:
            require(name == r.imports(t)[va] == "_Unwind_Resume", row)
        else:
            require(CALLS[va] in name, row)
            row["callee_extent"] = len(t.body(va))
        refs.append(row)
    return refs


def diagnose(t, src, dst, refs):
    a, b = list(t.disassemble(0, src)), list(t.disassemble(VA, dst))
    require(len(a) == len(b) == 297 and sum(i.size for i in a) == len(src)
            and sum(i.size for i in b) == len(dst), "extent")
    targets = {i.address: j.address for i, j in zip(a, b)}
    fixups = {int(r["site"], 16): r for r in refs}
    frame, branches = [], []
    for i, j in zip(a, b):
        require(i.mnemonic == j.mnemonic, hex(j.address))
        if j.address in fixups:
            ref = fixups[j.address]
            n = ref["source"]["offset"] - i.address
            require(n == ref["target_offset"] + VA - j.address and n in (1, 2, 3)
                    and i.bytes[:n] == j.bytes[:n] and i.size == j.size == n + 4, ref)
        elif j.mnemonic.startswith("j"):
            dest = j.operands[0].imm
            require(targets[i.operands[0].imm] == dest and i.size == j.size and
                    i.bytes[:i.imm_offset] == j.bytes[:j.imm_offset], hex(j.address))
            branches.append([hex(j.address), hex(dest), i.bytes.hex(), j.bytes.hex()])
        elif i.bytes != j.bytes:
            require(FRAME.get(j.address) == (i.mnemonic, i.op_str, j.op_str), hex(j.address))
            frame.append([hex(j.address), i.bytes.hex(), j.bytes.hex(), *FRAME[j.address]])
    require(len(frame) == 6, "frame differences")
    return frame, branches


def audit(root, write):
    t = r.Target()
    dst = t.body(VA)
    print("RE-009 #3923 node #115", sha(t.data))
    caller = next(i for i in t.disassemble(0x2754C70, t.body(0x2754C70)) if i.address == 0x2754DAF)
    require(caller.mnemonic == "call" and caller.operands[0].imm == VA, "caller")
    unit, d = build(root / "one")
    repeat, _ = build(root / "two")
    require(unit[1:] == repeat[1:], "two-build difference")
    _, sym, src, fields = unit
    require(len(src) == 1291 and len(dst) == 1279, "reassess candidate")
    print(hex(VA), "extent mismatch", len(src), len(dst), sha(src), sha(dst))
    refs = bindings(t, dst, fields, d)
    frame, branches = diagnose(t, src, dst, refs)
    print("297 instructions,", len(branches), "internal branches,", len(refs), "external fields")
    for item in frame:
        print(*item)
    wrong, _ = build(root / "boundary", 62)
    print("62/31 control", len(wrong[2]), sha(wrong[2]))
    changed = bytearray(dst)
    changed[refs[0]["target_offset"]] ^= 1
    require(len(wrong[2]) == len(src), "threshold control should preserve length")
    branch = bytearray(dst)
    branch[int(branches[0][0], 16) - VA + 2] ^= 1
    for label, test in (("threshold", lambda: diagnose(t, wrong[2], dst, refs)),
                        ("branch", lambda: diagnose(t, src, bytes(branch), refs)),
                        ("opcode", lambda: diagnose(t, src, bytes([dst[0] ^ 1]) + dst[1:], refs)),
                        ("call", lambda: bindings(t, bytes(changed), fields, d))):
        try:
            test()
        except (ValueError, KeyError) as exc:
            print("rejected", label, str(exc))
        else:
            raise ValueError(label)
    data = dict(target_sha256=sha(t.data), caller=caller.bytes.hex(), start=VA, end=VA + len(dst),
                source_symbol=sym, source_length=len(src), source_body_sha256=sha(src),
                target_body_sha256=sha(dst), status="extent-mismatch", relocation_qualified=False,
                frame=frame, branches=branches, references=refs)
    for name, body in (("candidate.bin", src), ("comparison.json", (json.dumps(data, indent=2)+"\n").encode())):
        if write:
            (HERE / name).write_bytes(body)
        require((HERE / name).read_bytes() == body, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    (r.ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=r.ROOT / "work") as directory:
        audit(Path(directory), parser.parse_args().write)
