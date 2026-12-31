#!/usr/bin/env python3
"""Reproduce the central claim sink call sites and both compiled conversion FDEs."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
prior = HERE.parent / "RE-010-node115-dispatch-admission/verify.py"
spec = importlib.util.spec_from_file_location("dispatch_admission", prior)
ad = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ad)
require, digest, read = ad.require, ad.digest, ad.read
ROOTS = {"entry": 0x434f660, "value": 0x434f790}
CALLS = {
    0x2c041b0: 0x2bfb830, 0x2bfb874: 0x3c17fc0,
    0x2bfb9d8: 0x45547e0, 0x2bfba2a: 0x3c49360,
    0x2bfba6b: 0x3bfa910, 0x2bfba86: 0x3bf61d0,
    0x2bfbaa3: 0x434f790, 0x2bfbb4e: 0x2a8a8e0,
    0x2bfbc31: 0x421b2e0, 0x2bfbcb1: 0x3fbb2a0,
    0x3bfaa4a: 0x3c003c0, 0x3bfab9e: 0x434f660,
    0x2a8a99a: 0x26f6bd0,
}
SITES = {
    0x2bfb8e2: "add rax, 0x11", 0x2bfb8f3: "mov r15, qword ptr [rbx + 8]",
    0x2bfba66: "xor ecx, ecx", 0x2bfba68: "mov r8, r15",
    0x2bfba9a: "xor ecx, ecx", 0x2bfbab4: "cmp r14, 1",
    0x2bfbad7: "movabs rcx, 0x28f5c28f5c28f5c3",
    0x2bfbb0f: "cmp qword ptr [rax + rcx + 0x40], 4",
    0x2bfbb28: "movabs rax, 0x2386f26fc10000", 0x2bfbb40: "mov ecx, 1",
    0x2bfbb4b: "xor r8d, r8d", 0x2bfbcc7: "jne 0x2bfb8f0",
    0x2bfbced: "mov word ptr [rbx], 0x1a2",
    0x3bfaa3d: "lea rdi, [r15 + 0x590]", 0x3bfaa5e: "mov qword ptr [rbx], rax",
    0x3bfabae: "mov qword ptr [rbx + 0x10], rdx",
    0x2a8a9a2: "movabs rbx, 0x346dc5d63886594b",
    0x2a8a9d7: "mov qword ptr [r12 + 0x10], rax",
    0x2a8a9fd: "mov qword ptr [r12 + 0x18], rax",
    0x26f6d6a: "mov word ptr [rax + rcx + 0x44], 0x200",
    0x3fbb38e: "mov rsi, qword ptr [r14 + r15]",
}
BINDINGS = {
    "entry": (0x6476a48, 0x64df830, 0x64768d8, 0x64df830),
    "value": (0x64dfaf8, 0x6476a48, 0x64df830, 0x64768d8, 0x64df830),
}


def build(directory):
    output = directory / "native.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                    "--emit=obj", "--crate-type=lib", "native.rs", "-o", output],
                   check=True, cwd=HERE)
    obj = output.read_bytes()
    roots = {}
    for names, body, fields in ad.object_functions(obj):
        for name in ROOTS:
            symbol = next((s for s in names if f"{len(name)}{name}17h" in s), None)
            if symbol:
                rel = ad.symbols(obj, symbol)
                require(fields == [r[:3] for r in rel] and name not in roots, symbol)
                roots[name] = (symbol, body, rel)
    require(set(roots) == set(ROOTS), "missing rebuild")
    return roots


def audit(im, roots):
    dyn = {va: add for va, info, add in struct.iter_unpack(
        "<QQq", ad.part(im.blob, im.named[".rela.dyn"])) if info == 8}
    require(dyn[0x64dfaf8] == 0x63efec0 and dyn[0x64df830] == 0x1680c10, "helper GOT")
    for loc, row in [(0x6476a48, (19, 1206, 57)), (0x64768d8, (19, 119, 33))]:
        require(read(im, dyn[loc], 19) == b"l1/src/spot_meta.rs", "location source")
        require(struct.unpack("<QII", read(im, loc + 8, 16)) == row, "location")
    require(read(im, 0x46e992, 43) == b'called `Option::unwrap()` on a `None` value', "panic")
    require(read(im, 0x459f10, 4) == b'HYPE', "token exemption")
    table = 0x7bf998
    require(table + struct.unpack("<i", read(im, table + 17 * 4, 4))[0] == 0x3fbb38e,
            "drop-only collector")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    disasm, fdes = {}, []
    for va in sorted({0x2c03ed0, 0x63efec0, 0x1680c10, *CALLS.values()}):
        start, end = im.exact_fde(va)
        raw = read(im, va, end - start)
        ops = list(md.disasm(raw, va))
        require(ops[-1].address + ops[-1].size == end, "incomplete decode")
        fdes.append(dict(start=hex(va), end=hex(end), sha256=digest(raw), instructions=len(ops)))
        disasm.update((o.address, o) for o in ops)
    sites = ["va\toffset\tbytes\top\tlinked"]
    controls = []
    for va in sorted({*SITES, *CALLS, 0x2bfbb20}):
        op = disasm[va]
        desc = op.mnemonic + " " + op.op_str
        linked = "-"
        if va in CALLS:
            def target(raw):
                dest = ad.signed_target(va, raw, op.size - 4)
                return dyn.get(dest) if "rip" in desc else dest
            require(op.mnemonic == "call" and target(op.bytes) == CALLS[va], hex(va))
            require(target(ad.mutate(op.bytes, op.size - 4)) != CALLS[va], "call mutation")
            controls.append(f"call {va:#x}")
            linked = hex(CALLS[va])
        elif va == 0x2bfbb20:
            require(ad.signed_target(va, op.bytes, op.size - 4) == 0x459f10, desc)
        else:
            require(SITES[va] == desc, desc)
        sites.append(f"{va:#x}\t{im.offset(va):#x}\t{op.bytes.hex()}\t{desc}\t{linked}")
    builds, rebuilt = [], []
    for name, va in ROOTS.items():
        symbol, body, fields = roots[name]
        start, end = im.exact_fde(va)
        raw = read(im, start, end - start)
        require(len(raw) == len(body), "unequal extents")
        rel = []
        for (off, kind, add, sym), expected in zip(fields, BINDINGS[name], strict=True):
            require(add == -4 and ad.signed_target(va, raw, off) == expected, "binding")
            require(any(o.address + o.size == va + off + 4 and o.mnemonic in ("call", "lea")
                        for o in disasm.values()), "field outside call or lea")
            if expected == 0x64dfaf8:
                require(kind == 9 and sym == "__udivti3", sym)
            elif expected == 0x64df830:
                require(kind == 9 and "unwrap_failed" in sym, sym)
            else:
                require(kind == 2 and sym.startswith(".data.rel.ro."), sym)
            rel.append(dict(offset=off, kind=kind, addend=add, width=4, symbol=sym,
                            destination=hex(expected), linked=hex(dyn[expected])))
        cmp = ad.compare(body, raw, rel)
        require(cmp["relocation_qualified"], name)
        require(not ad.compare(ad.mutate(body, 0), raw, rel)["relocation_qualified"], name)
        controls.append(f"{name} opcode")
        for field in rel:
            off = field["offset"]
            changed = ad.mutate(raw, off)
            require(ad.compare(body, changed, rel)["relocation_qualified"] and
                    ad.signed_target(va, changed, off) != ad.signed_target(va, raw, off), "mask")
            controls.append(f"{name} displacement {off}")
        builds.append(dict(name=name, start=start, end=end, length=len(body), symbol=symbol,
                           target_sha256=digest(raw), source_body_sha256=digest(body),
                           relocations=rel, comparison=cmp))
        rebuilt.append(body.hex())
    data = dict(sha256=ad.SHA256, fdes=fdes, builds=builds, controls=controls)
    print(len(fdes), "complete FDEs,", len(CALLS), "call targets,", len(controls),
          "corruption controls,", [(b['name'], b['length'], b['comparison']['raw_equal_bytes'])
                                   for b in builds])
    return {"records.json": json.dumps(data, indent=2, sort_keys=True) + "\n",
            "sites.tsv": "\n".join(sites) + "\n", "rebuilt.hex": "\n".join(rebuilt) + "\n"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        roots = build(Path(a))
        require(roots == build(Path(b)), "rebuild drift")
    for name, text in audit(ad.load_image(), roots).items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        require(path.read_bytes() == text.encode(), name + " drift")


if __name__ == "__main__":
    main()
