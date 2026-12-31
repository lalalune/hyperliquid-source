#!/usr/bin/env python3
"""RE-008. Verify the #115 QC prefix reader, including the unequal caller."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LIMBS = HERE.parent / "RE-008-node115-consensus-signature-limbs"
sys.path.insert(0, str(LIMBS))
from replay_limbs import (ROOT, SHA, FLAGS, CRATE, prepare, Target, Object, MD, check,
                          sha, compare, load_registry, registered_body, check_operand,
                          X86_OP_IMM, table, prior_results, incoming)

QC, WORD, HASH, VOTERS = 0x5968d20, 0x5821250, 0x5821430, 0x4de6470
VECTOR, ROW, SIGNATURE, GROUP = 0x5825e60, 0x5820e50, 0x542efe0, 0x5821540


def compile_and_test(dest, archive):
    check(sha((LIMBS/"limbs.rs").read_bytes()) == "9d1e0875f8a71d5e5d5adab87b0c5ba794fe66412ec631d56533394b14e185c2", "limb reader source")
    prepare(dest, archive)
    shutil.copyfile(HERE/"qc.rs", dest/"qc.rs")
    common = FLAGS+["--extern", "bincode_fork=libbincode_fork.rlib", "-Ldependency=."]
    subprocess.run(common+["--crate-type=rlib", "--crate-name=qc", "-Crelocation-model=pie",
                           "--extern", "collector=libcollector.rlib", "--cfg=upstream",
                           "--emit=obj,link", "qc.rs"], cwd=dest, check=True)
    code = (dest/"qc.o").read_bytes()
    member, = [m for m in subprocess.check_output(["ar", "t", "libqc.rlib"], cwd=dest,
                                                   text=True).splitlines() if m.endswith(".o")]
    check(subprocess.check_output(["ar", "p", "libqc.rlib", member], cwd=dest) == code,
          "tested archive member")
    target = dest/"consensus"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_HOME=str(dest/"empty"),
               CARGO_BUILD_JOBS="2")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", ROOT/"src/node115-consensus/Cargo.toml"],
                   cwd=ROOT, env=env, check=True)
    deps = target/"release/deps"
    lib, = deps.glob("libnode115_consensus-*.rlib")
    subprocess.run(common+["--test", HERE/"cases.rs", "--extern", "qc=libqc.rlib",
                           "--extern", f"node115_consensus={lib}", f"-Ldependency={deps}",
                           "-o", "cases"], cwd=dest, check=True)
    subprocess.run([dest/"cases", "--test-threads=1"], cwd=dest, check=True)
    return Object(code)


def trace(target):
    checks = {
        QC: [(0x139, "movabs", "rax, 0x8000000000000001"),
             (0x1c8, "movups", "xmmword ptr [rbx + 0x48], xmm0"),
             (0x1cc, "movups", "xmmword ptr [rbx + 0x58], xmm1"),
             (0x1d0, "mov", "qword ptr [rbx + 0x20], r15"),
             (0x1d4, "mov", "qword ptr [rbx + 0x28], r12"),
             (0x1d8, "mov", "qword ptr [rbx + 0x30], r13"),
             (0x1dc, "mov", "qword ptr [rbx + 0x38], rbp"),
             (0x1e5, "mov", "qword ptr [rbx + 0x40], rax")],
        VOTERS: [(0xd, "lea", ROW), (0x19, "call", VECTOR),
                 (0x6a, "call", 0x5b2d7c0), (0x7e, "cmp", "rdx, 0x40"),
                 (0x82, "jbe", 0x4de6563), (0xad, "call", 0x515d480),
                 (0x159, "cmp", "rsi, 0x15"), (0x16c, "call", 0x53e6aa0)],
        VECTOR: [(0x11, "mov", "r14, rdx"), (0x22, "call", WORD),
                 (0x41, "mov", "ecx, 0x60"), (0x49, "mul", "rcx"),
                 (0x4c, "jo", 0x5825ec1), (0x4e, "add", "rax, qword ptr [r15 + 0x20]"),
                 (0x52, "jb", 0x5825ec1), (0x58, "mov", "qword ptr [r15 + 0x20], rax"),
                 (0x5c, "cmp", "rax, rcx"), (0x9c, "cmp", "r12, 0x2aaa"),
                 (0x15a, "cmp", "rax, 0x60"), (0x164, "add", "rax, -0x60"),
                 (0x168, "mov", "qword ptr [r15 + 0x20], rax"), (0x177, "call", "r14")],
        ROW: [(0xe, "cmp", "rdi, -0x15"), (0x1c, "add", "rdi, 0x14"),
              (0x20, "mov", "qword ptr [rsi + 0x20], rdi"),
              (0x2d, "cmp", "rcx, 0x13"), (0x64, "lea", "rdx, [rax + 0x14]"),
              (0xac, "call", SIGNATURE)],
        SIGNATURE: [(0x18, "call", GROUP), (0x5c, "call", GROUP),
                    (0x10d, "cmp", "dword ptr [r14], 1"),
                    (0x11f, "cmp", "rdi, -1"), (0x129, "lea", "r9, [rdi + 1]"),
                    (0x12d, "mov", "qword ptr [r14 + 0x20], r9"),
                    (0x147, "movzx", "edx, byte ptr [rdi]"),
                    (0x150, "mov", "qword ptr [r14 + 0x10], rdi"),
                    (0x154, "mov", "qword ptr [r14 + 0x18], rsi")],
    }
    label = b"core::option::Option<node::consensus::types::Qc>"
    for base, inner, text in [(0x4e05180, QC, 0x917451), (0x232b370, 0x2e3c2e0, 0x5eb1f5)]:
        checks[base] = [(0x1e, "cmp", "rcx, -1"), (0x30, "mov", "qword ptr [rsi + 0x20], r9"),
                        (0x4a, "movzx", "ecx, byte ptr [rdi]"),
                        (0x53, "mov", "qword ptr [rsi + 0x10], rdi"),
                        (0x57, "mov", "qword ptr [rsi + 0x18], rdx"),
                        (0x5b, "test", "ecx, ecx"), (0x5d, "je", base+0xca),
                        (0x5f, "cmp", "ecx, 1"), (0x62, "jne", base+0xd6),
                        (0x76, "call", inner), (0xd6, "mov", "dil, 5"),
                        (0xd9, "lea", text), (0xe7, "mov", "dword ptr [rax + 0xc], ecx"),
                        (0xee, "mov", "qword ptr [rax + 0x18], 0x30"),
                        (0xf6, "lea", 0x451270)]
        check(len(label) == 48 and target.read(".rodata", text, 48) == label, "option type")
        check(target.read(".rodata", 0x451270, 16) == struct.pack("<QII", 0, 0, 1),
              "permitted tag range")
    evidence = []
    for base, spec in checks.items():
        raw = target.body(base)
        ops = {i.address-base: i for i in MD.disasm(raw, base)}
        rows = []
        for offset, op, arg in spec:
            i = ops[offset]
            if op == "lea" and isinstance(arg, int):
                check_operand(i, 2, i.disp_offset, arg)
                reg = "rcx," if offset == 0xf6 else "rdx,"
                operand = arg if i.op_str.startswith(reg) else None
            elif isinstance(arg, int):
                check(i.operands[0].type == X86_OP_IMM, "control transfer")
                operand = i.operands[0].imm
            else:
                operand = i.op_str
            check((i.mnemonic, operand) == (op, arg), (hex(i.address), i.mnemonic, operand))
            rows.append(dict(pc=i.address, instruction=i.bytes.hex(), op=op, operand=arg))
        evidence.append(dict(start=base, end=target.ends[base], sha256=sha(raw), observations=rows))
    return evidence


def compare_caller(obj):
    target = Target()
    registry = load_registry({WORD, HASH, GROUP})
    matched = {a: registered_body(registry, target, a) for a in registry}
    inv, _ = prior_results(target)
    ops = {int(r["pc"], 16): r for r in table("operands.tsv")}
    callers = incoming(target, QC, inv, ops)
    check([r["pc"] for r in callers] == [0x4e051f6], "QC parent")
    name, idx = obj.function("qc6decode", 494)
    raw, body = obj.body(idx), target.body(QC)
    linked = bytearray(raw)
    ins = {i.address+i.size: i for i in MD.disasm(body, QC)}
    roles = [(WORD, "Decode$GT$6decode")]*5 + [(HASH, "decode_u8_array"), (VOTERS, "qc5votes")]
    rel, sites = [], []
    for (off, typ, add, symbol, sid, val), (va, token) in zip(obj.relocs(idx), roles, strict=True):
        check((typ, add, val) == (4, -4, 0) and raw[off:off+4] == bytes(4)
              and token in symbol and sid, "object call")
        call = ins[QC+off+4]
        check_operand(call, 4, QC+off-call.address, va)
        local = obj.body(sid)
        check(obj.function(token, len(local))[1] == sid, "local definition")
        if va == HASH:
            check(local == matched[HASH] == target.body(HASH), "fixed 32-byte read")
        if va == WORD:
            check(len(local) == 228 and len(matched[WORD]) == 229, "local scalar negative")
        rel.append(dict(offset=off, type=typ, width=4, addend=add))
        sites.append(dict(pc=call.address, destination=va, instruction=call.bytes.hex(),
                          symbol=symbol, local_length=len(local), local_sha256=sha(local),
                          target_length=len(target.body(va)), target_sha256=sha(target.body(va))))
        struct.pack_into("<i", linked, off, va+add-QC-off)
        try:
            check_operand(call, 4, QC+off-call.address, va+1)
        except ValueError:
            pass
        else:
            raise ValueError("accepted shifted callee")
    comparison = compare(raw, body, rel)
    diffs = [i for i, (a, b) in enumerate(zip(linked, body, strict=True)) if a != b]
    check(not comparison["relocation_qualified"] and len(diffs) == 33
          and comparison["non_relocation_difference_offsets"] == diffs, "unmasked differences")
    _, limb = obj.function("limbs5limbs", 479)
    check(obj.body(limb) == matched[GROUP], "limb section identity")
    return dict(target_sha256=SHA, callers=callers, observations=trace(target), start=QC,
                end=target.ends[QC], source_symbol=name, source_hex=raw.hex(),
                source_sha256=sha(raw), target_body_sha256=sha(body), sites=sites,
                relocations=rel, comparison=comparison, fixed_layout_sha256=sha(linked),
                differing_bytes=[dict(offset=i, source=linked[i], target=body[i]) for i in diffs])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        report = compare_caller(compile_and_test(Path(temp), archive))
    data = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, "QC comparison report")
    print("RE-008", SHA, "records.json", sha(data))
    print(sum(len(r["observations"]) for r in report["observations"]),
          "instructions across", len(report["observations"]), "FDEs")
    print("QC comparison, excluded from registry", report["comparison"])


if __name__ == "__main__":
    main()
