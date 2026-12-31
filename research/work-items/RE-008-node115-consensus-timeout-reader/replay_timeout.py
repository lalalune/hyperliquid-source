#!/usr/bin/env python3
"""RE-008. Trace the #115 TC decoder and compare two local Rust implementations."""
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
PRIOR = HERE.parent/"RE-008-node115-consensus-qc-reader"
sys.path.insert(0, str(PRIOR))
from replay_qc import (ROOT, SHA, MD, Target, Object, sha, check, compare_caller,
                       FLAGS, LIMBS, prepare, CRATE, QC, GROUP, WORD, X86_OP_IMM)
from capstone.x86 import X86_REG_RIP
from references import imports

TC, VECTOR, ROW, VALUE, NORMALIZE = 0x5968f10, 0x58258f0, 0x5820c70, 0x542c290, 0x4dbf950
# Each operand is either exact text, a direct target, or (register, RIP target).
CHECKS = {
    TC: [(0x16, "movabs", "r12, 0x8000000000000001"), (0x25, "call", WORD),
         (0x33, "mov", "r15, qword ptr [rsp + 0x10]"), (0x40, "call", QC),
         (0x64, "cmp", "r13, r12"), (0x119, "lea", ("rdx", ROW)), (0x128, "call", VECTOR),
         (0x137, "cmp", "al, 0x12"), (0x177, "call", NORMALIZE),
         (0x21d, "mov", "edx, 0x88"), (0x225, "call", ("", 0x64df508)),
         (0x22b, "mov", "qword ptr [rbx + 0x88], r15")],
    VECTOR: [(0x11, "mov", "r14, rdx"), (0x22, "call", WORD), (0x41, "mov", "ecx, 0x68"),
             (0x49, "mul", "rcx"), (0x4c, "jo", VECTOR+0x61),
             (0x4e, "add", "rax, qword ptr [r15 + 0x20]"), (0x52, "jb", VECTOR+0x61),
             (0x58, "mov", "qword ptr [r15 + 0x20], rax"), (0x5c, "cmp", "rax, rcx"),
             (0x61, "mov", "byte ptr [rbx], 2"), (0x9c, "cmp", "r12, 0x2762"),
             (0xbc, "call", ("", 0x64df480)), (0xf5, "imul", "rcx, r13, 0x68"), (0x15c, "cmp", "rax, 0x68"),
             (0x160, "jb", VECTOR+0x270), (0x166, "add", "rax, -0x68"),
             (0x16a, "mov", "qword ptr [r15 + 0x20], rax"), (0x179, "call", "r14"),
             (0x1e1, "call", ("", 0x64e4ff8)), (0x255, "call", ("", 0x64df4a0)),
             (0x270, "lea", ("rdi", 0x64b0ff0)), (0x277, "call", ("", 0x64df848)),
             (0x287, "call", ("", 0x64df498)), (0x2a7, "call", ("", 0x64df4a0)),
             (0x2b0, "call", 0x63f0a50)],
    ROW: [(0x1c, "add", "rdi, 0x14"), (0x20, "mov", "qword ptr [rsi + 0x20], rdi"),
          (0x2d, "cmp", "rcx, 0x13"), (0x33, "mov", "edx, 0x14"),
          (0x38, "sub", "rdx, rcx"), (0x6c, "mov", "qword ptr [rsi + 0x10], rdx"),
          (0x70, "mov", "qword ptr [rsi + 0x18], rcx"), (0xac, "call", VALUE),
          (0x1ad, "mov", "qword ptr [r14], 0")],
    VALUE: [(0x1a, "call", WORD), (0x35, "call", GROUP), (0xa7, "call", GROUP),
            (0x183, "cmp", "rdi, -1"), (0x18d, "lea", "r9, [rdi + 1]"),
            (0x191, "mov", "qword ptr [r14 + 0x20], r9"), (0x195, "cmp", "rdi, r8"),
            (0x1af, "movzx", "edx, byte ptr [rdi]"), (0x1b8, "mov", "qword ptr [r14 + 0x10], rdi"),
            (0x1bc, "mov", "qword ptr [r14 + 0x18], rsi"),
            (0x24f, "mov", "qword ptr [rbx + 8], r12"), (0x253, "mov", "byte ptr [rbx + 0x50], dl")],
    NORMALIZE: [(0x2e, "call", 0x5b2e330), (0x3e, "cmp", "rdx, 0x40"),
                (0x42, "jbe", NORMALIZE+0x7c), (0x44, "imul", "rdx, rdx, 0x68"),
                (0x68, "call", 0x5164930), (0x9b, "call", 0x5808d90),
                (0xbb, "cmp", "rsi, 0x15"), (0xbf, "jae", NORMALIZE+0xd8),
                (0xce, "call", 0x53ea3d0), (0xe0, "call", ("", 0x64e88e0))],
}


SLOTS = {
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
    0x64df848: 0x1681e40, 0x64e4ff8: 0x5962930, 0x64e88e0: 0x4f3ada0,
}


def bindings(t):
    external = imports(t)
    check(external[0x64df508] == (6, 7, "memcpy"), "payload copy import")
    check(external[0x64ee178] == (7, 6, "_Unwind_Resume"), "unwind import")
    path = b"z_forks/bincode-fork/src/de/decoder.rs"
    site = 0x64b0ff0
    data = struct.pack("<QQII", 0, len(path), 93, 13)
    check(t.relative[site] == 0x434850 and t.read(".data.rel.ro", site, len(data)) == data
          and t.read(".rodata", t.relative[site], len(path)) == path, "refund location")
    entries = []
    for slot, va in SLOTS.items():
        check(t.relative[slot] == va, "helper slot")
        entries.append(dict(slot=slot, resolved=va, end=t.ends[va], sha256=sha(t.body(va))))
    return dict(relative=entries, external={hex(k): external[k] for k in (0x64df508, 0x64ee178)},
                refund=dict(address=site, raw=data.hex(), file=t.relative[site], path=path.decode()))


def trace(t):
    records = []
    for addr, pattern in CHECKS.items():
        body = t.body(addr)
        instructions = {i.address-addr: i for i in MD.disasm(body, addr)}
        check(sum(i.size for i in instructions.values()) == len(body), "partial disassembly")
        detail = []
        for offset, mnemonic, value in pattern:
            ins = instructions[offset]
            if isinstance(value, tuple):
                check(ins.operands[-1].mem.base == X86_REG_RIP, "RIP operand")
                reg = ins.reg_name(ins.operands[0].reg) if len(ins.operands) == 2 else ""
                actual = (reg, ins.address+ins.size+ins.disp)
            elif isinstance(value, int):
                check(ins.operands[0].type == X86_OP_IMM, "immediate")
                actual = ins.operands[0].imm
            else:
                actual = ins.op_str
            check((ins.mnemonic, actual) == (mnemonic, value), (hex(ins.address), mnemonic, actual, value))
            detail.append(dict(pc=ins.address, instruction=ins.bytes.hex(), op=mnemonic, operand=actual))
        records.append(dict(start=addr, end=t.ends[addr], sha256=sha(body), observations=detail))
    return records


def build(folder, archive, cargo_target):
    for file, digest in [(LIMBS/"limbs.rs", "9d1e0875f8a71d5e5d5adab87b0c5ba794fe66412ec631d56533394b14e185c2"),
                         (PRIOR/"qc.rs", "c584c05427cb873269610d348d90867df6a593238347f08769fa038d7f9f508d"),
                         (PRIOR/"records.json", "b0a851db92b8c5f39660d3f4275bfec3bdae86553f75f3e9e988973e54f586b2")]:
        check(sha(file.read_bytes()) == digest, file.name)
    prepare(folder, archive)
    (folder/"qc.rs").write_bytes((PRIOR/"qc.rs").read_bytes()+(HERE/"tc.rs").read_bytes())
    shutil.copyfile(HERE/"cases.rs", folder/"cases.rs")
    common = FLAGS+["--extern", "bincode_fork=libbincode_fork.rlib", "-Ldependency=."]
    subprocess.run(common+["--crate-type=rlib", "--crate-name=qc", "-Crelocation-model=pie",
                           "--extern", "collector=libcollector.rlib", "--cfg=upstream",
                           "--emit=obj,link", "qc.rs"], cwd=folder, check=True)
    raw = (folder/"qc.o").read_bytes()
    member, = [m for m in subprocess.check_output(["ar", "t", "libqc.rlib"], cwd=folder,
                                                  text=True).splitlines() if m.endswith(".o")]
    check(raw == subprocess.check_output(["ar", "p", "libqc.rlib", member], cwd=folder),
          "test rlib contains comparison object")
    target = cargo_target or folder/"consensus"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_HOME=str(folder/"empty"), CARGO_BUILD_JOBS="2")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", ROOT/"src/node115-consensus/Cargo.toml"], cwd=ROOT, env=env, check=True)
    deps = target/"release/deps"
    lib, = [p for p in deps.glob("libnode115_consensus-*.rlib")
            if p.samefile(target/"release/libnode115_consensus.rlib")]
    subprocess.run(common+["--test", "cases.rs", "--extern", "qc=libqc.rlib",
                           "--extern", f"node115_consensus={lib}", f"-Ldependency={deps}",
                           "-o", "cases"], cwd=folder, check=True)
    subprocess.run([folder/"cases", "--test-threads=1"], cwd=folder, check=True)
    return Object(raw)


def compare(t, obj, observed):
    prior = compare_caller(obj)
    check(prior["source_hex"] == json.loads((PRIOR/"records.json").read_bytes())["source_hex"],
          "QC code changed")
    for record, token in zip(observed, ["qc7timeout", "qc12timed_vector", "qc9timed_row",
                                       "qc11timed_value", "qc9from_rows"], strict=True):
        name, section, length = next((n, i, size) for n, typ, i, start, size in obj.syms
                                     if typ == 2 and token in n and start == 0)
        check(obj.function(token, length) == (name, section), "function selection")
        raw = obj.body(section)
        expected = len(t.body(record["start"]))
        check(len(raw) != expected, "new equal extent requires comparison")
        relocs = [dict(offset=off, type=typ, addend=add, symbol=sym, section=sid, value=val)
                  for off, typ, add, sym, sid, val in obj.relocs(section)]
        record.update(source_symbol=name, source_hex=raw.hex(), source_sha256=sha(raw),
                      source_relas=relocs, comparison_mode="extent-mismatch")
        print(f'{record["start"]:#x} {token} source {len(raw)} target {expected} excluded')
    return dict(target_sha256=SHA, records=observed, qc_source_sha256=prior["source_sha256"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--cargo-target", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    observed = trace(t)
    print(sum(len(r["observations"]) for r in observed), "target instructions across five FDEs", flush=True)
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        obj = build(Path(temp), archive, args.cargo_target.resolve() if args.cargo_target else None)
        result = compare(t, obj, observed)
    result["bindings"] = bindings(t)
    for slot in [*SLOTS, 0x64b0ff0]:
        t.relative[slot] ^= 1
        try:
            bindings(t)
        except ValueError as e:
            check(str(e) == ("refund location" if slot == 0x64b0ff0 else "helper slot"), "wrong control")
        else:
            raise ValueError("accepted displaced slot")
        finally:
            t.relative[slot] ^= 1
    print("Six helper slot and one Location pointer mutations rejected")
    data = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    path = HERE/"records.json"
    if args.write and not path.exists():
        path.write_bytes(data)
    check(path.read_bytes() == data, "timeout reader evidence")
    print("RE-008", SHA, "records.json", sha(data))


if __name__ == "__main__":
    main()
