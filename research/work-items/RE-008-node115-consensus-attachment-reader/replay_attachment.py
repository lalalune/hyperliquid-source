#!/usr/bin/env python3
"""RE-008. Compare the selected #115 attachment row and its nested readers."""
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
sys.path.insert(0, str(HERE.parent/"RE-008-node115-consensus-signature-limbs"))
from replay_limbs import (ROOT, SHA, FLAGS, CRATE, prepare, Target, Object, MD, check,
                          sha, compare, load_registry, registered_body, check_operand,
                          table, prior_results)
from references import imports, describe

PARENT, VECTOR, ROW = 0x4e052f0, 0x5824840, 0x4e04e90
HASH, BLOB, BYTE, WORD = 0x5821430, 0x5824b60, 0x5b56950, 0x5821250
GOT = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df598: (0x6355900, "_rjem_calloc"),
}
PLT, MEMCPY = 0x63f0a50, 0x64df508
# Target instruction offsets. The negative comparison's local offsets differ.
LINKS = {
    ROW: [(0x17, 4, HASH), (0x55, 2, BYTE), (0x64, 4, BLOB), (0x86, 9, 0x64df480),
          (0x102, 9, 0x64df490), (0x11a, 9, 0x64df4a0), (0x123, 4, PLT)],
    BYTE: [],
    BLOB: [(0x19, 4, WORD), (0x90, 9, 0x64df498), (0xa6, 9, 0x64df598), (0xca, 9, MEMCPY)],
}
TRIPLE = "x86_64-unknown-linux-gnu"
HARNESS = HERE.parent/"RE-002-node115-collections-monomorph-census/harness"


def build(dest, archive, cache):
    check(sha((HARNESS/"Cargo.lock").read_bytes()) ==
          "2668022de517e8a2aa780f7bdea66385b4cdfd107ec109811698ff67655598ee", "lockfile")
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_BUILD_JOBS="3",
               CARGO_TARGET_DIR=str(cache))
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", HARNESS/"Cargo.toml",
                    "-p", "tikv-jemallocator", "--release", "--target", TRIPLE, "--offline",
                    "--locked"], env=env, cwd=ROOT, check=True)
    deps = cache/TRIPLE/"release/deps"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    prepare(dest, archive)
    subprocess.run(FLAGS+["--crate-type=rlib", "--crate-name=attachment_reader",
                           "-Cembed-bitcode=yes", "--extern", "node115_u64_reader_state=libreader.rlib",
                           ROOT/"src/node115-attachment-reader/lib.rs"], cwd=dest, check=True)
    for name in ("attach.rs", "cases.rs"):
        shutil.copyfile(HERE/name, dest/name)
    args = FLAGS+["--target", TRIPLE, "--crate-name=attach", "-Cno-vectorize-slp",
                  "-Crelocation-model=pie", "-Ccodegen-units=16", "-Clto=thin", "--test",
                  "-Csave-temps", "--emit=obj,link", "-Ldependency=.", f"-Ldependency={deps}",
                  "--extern", f"tikv_jemallocator={allocator}"]
    for lib in ("bincode_fork", "reader", "attachment_reader"):
        args += ["--extern", f"{lib}=lib{lib}.rlib"]
    subprocess.run(args+["attach.rs"], cwd=dest, check=True)
    subprocess.run([dest/"attach", "--test-threads=1", "--nocapture"], cwd=dest, check=True)
    objects = [Object(p.read_bytes()) for p in dest.glob("attach.attach.*.rcgu.o")]
    found = {}
    for va, token, size in [(ROW, "6attach6attach", 296), (BYTE, "6attach4byte", 89),
                            (BLOB, "5blobs4blob", 248), (HASH, "15decode_u8_array", 115),
                            (WORD, "u64$u20$as$u20$bincode_fork..Decode", 226)]:
        obj, = [o for o in objects if any(k == 2 and token in nm for nm, k, *_ in o.syms)]
        name, idx = obj.function(token, size)
        found[va] = obj, name, idx
    return found


def chain(target, inventory):
    row, = [r for r in table("operands.tsv") if int(r["destination"], 16) == ROW]
    check(int(row["start"], 16) == PARENT and row["pc"] == inventory[ROW]["caller_pcs"]
          and int(row["pc"], 16) == PARENT+0x6a, "selected reference")
    observed = []
    for base, sites in [
        (PARENT, [(0x6a, "lea", ROW), (0x76, "call", VECTOR)]),
        (VECTOR, [(0x11, "mov", "r14, rdx"), (0x14, "mov", "r15, rsi"),
                  (0x135, "add", "rax, -0x28"), (0x139, "mov", "qword ptr [r15 + 0x20], rax"),
                  (0x142, "mov", "rsi, r15"), (0x145, "call", "r14"),
                  (0x148, "mov", "r13, qword ptr [rsp + 0x38]"), (0x161, "test", "r13, r13")]),
        (ROW, [(0x81, "mov", "edi, 0x28"), (0x91, "mov", "qword ptr [rax], 1"),
               (0x98, "mov", "qword ptr [rax + 8], 1"),
               (0xa0, "mov", "qword ptr [rax + 0x10], r14"),
               (0xa4, "mov", "qword ptr [rax + 0x18], r15"),
               (0xa8, "mov", "qword ptr [rax + 0x20], r12")]),
    ]:
        body = target.body(base)
        ins = {i.address-base: i for i in MD.disasm(body, base)}
        for pos, mnemonic, arg in sites:
            i = ins[pos]
            check(i.mnemonic == mnemonic, "opcode")
            if arg == ROW:
                check_operand(i, 2, 3, ROW)
                check(i.bytes.hex() == row["target_instruction"] and i.op_str.startswith("rdx,"),
                      "callback register")
            elif arg == VECTOR:
                check_operand(i, 4, 1, VECTOR)
            else:
                check(i.op_str == arg, "instruction operands")
            observed.append([i.address, i.bytes.hex(), i.mnemonic, i.op_str])
    return dict(parent=PARENT, vector=VECTOR, vector_sha256=sha(target.body(VECTOR)),
                instructions=observed)


def bind(target, functions, external, va):
    obj, name, idx = functions[va]
    src = obj.body(idx)
    dst = target.body(va)
    source = {i.address+i.size: i for i in MD.disasm(src, 0)}
    captured = {i.address-va: i for i in MD.disasm(dst, va)}
    entries = list(obj.relocs(idx)) if ".rela"+obj.names[idx] in obj.idx else []
    linked, rel, sites = bytearray(src), [], []
    for (pos, kind, addr), (off, typ, add, sym, sid, value) in zip(LINKS[va], entries, strict=True):
        check(kind == typ and not value and add == -4 and src[off:off+4] == bytes(4), "RELA")
        a, b = source[off+4], captured[pos]
        check(a.bytes[:-4] == b.bytes[:-4] and a.mnemonic == ("lea" if kind == 2 else "call"),
              "instruction identity")
        check_operand(b, typ, b.size-4, addr)
        if va != BLOB:
            check(pos == a.address, "instruction offset")
        detail = {}
        if addr in functions:
            child, token, section = functions[addr]
            check(sym.removeprefix(".text.") == token, "source child")
            if sid:
                check(obj is child and sid == section, "section reference")
            detail["child_source_sha256"] = sha(child.body(section))
        elif addr in GOT:
            function, token = GOT[addr]
            check(sym.endswith(token) and target.relative[addr] == function, "GOT binding")
            detail["relative"] = function
        elif addr == PLT:
            record = describe(target, external, addr)
            check(sym == "_Unwind_Resume" and record[1:5] ==
                  (".plt", "0x64ee178", "7", "6/_Unwind_Resume"), "unwind JUMP_SLOT")
            detail["plt"] = record
        else:
            check(addr == MEMCPY and sym == "memcpy" and external[addr] == (6, 7, sym),
                  "memcpy GLOB_DAT")
            detail["import"] = external[addr]
        rel.append(dict(offset=off, type=typ, width=4, addend=add))
        sites.append(dict(pc=b.address, destination=addr, symbol=sym, **detail))
        struct.pack_into("<i", linked, off, addr+add-va-off)
    row = dict(start=va, end=target.ends[va], source_symbol=name,
               source_body_sha256=sha(src), target_body_sha256=sha(dst),
               relocations=rel, sites=sites)
    if va == BLOB:
        check((len(src), len(dst)) == (248, 249), "negative extent")
        row.update(source_hex=src.hex(), comparison_mode="extent-mismatch")
        return row, src
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, "fixed-layout equality")
    for field in rel:
        bad = bytearray(linked)
        bad[field["offset"]] ^= 1
        check(bad != dst and compare(bad, dst, rel)["relocation_qualified"], "operand control")
    bad = bytearray(src)
    bad[0] ^= 1
    check(not compare(bad, dst, rel)["relocation_qualified"], "opcode control")
    row.update(comparison=result, fixed_layout_sha256=sha(linked))
    return row, src


def verify(dest, archive, cache):
    target = Target()
    inv, _ = prior_results(target)
    before = (HERE.parent/"RE-008-node115-consensus-bundle-fields/records.json").read_bytes()
    check(sha(before) == "20f2d97bc908a9c23d71fc9ebd5efc755744bf0e40fdfc7caa83c644b084612b",
          "bundle coverage")
    remaining = set(json.loads(before)["coverage"]["missing"])
    check(ROW in remaining and not ({BYTE, BLOB} & set(inv)), "scope")
    remaining.remove(ROW)
    evidence = chain(target, inv)
    registry = load_registry({PARENT, HASH, WORD} | {f for f, _ in GOT.values()})
    prior = {hex(a): dict(id=r["id"], source_sha256=sha(registered_body(registry, target, a)),
                          target_sha256=sha(target.body(a))) for a, r in sorted(registry.items())}
    fun = build(dest, archive, cache)
    check(fun[HASH][0].body(fun[HASH][2]) == target.body(HASH), "fixed 32 reader")
    external = imports(target)
    rows, bodies = [], bytearray()
    for name, va in [("attachment row", ROW), ("byte callback", BYTE)]:
        row, src = bind(target, fun, external, va)
        row.update(name=name, source_offset=len(bodies))
        rows.append(row)
        bodies.extend(src)
    blob, _ = bind(target, fun, external, BLOB)
    scalar = fun[WORD][0].body(fun[WORD][2])
    check(len(scalar) == 226 and len(target.body(WORD)) == 229, "local scalar extent")
    coverage = dict(total=len(inv), matched=len(inv)-len(remaining), missing=sorted(remaining),
                    total_bytes=sum(int(r["length"]) for r in inv.values()),
                    matched_bytes=sum(int(r["length"]) for a, r in inv.items() if a not in remaining))
    return dict(target_sha256=SHA, records=rows, coverage=coverage, chain=evidence,
                registered=prior, blob=blob, local_scalar_hex=scalar.hex()), bytes(bodies)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", type=Path)
    ap.add_argument("--cache", type=Path, default=ROOT/"work/re008-attach/deps")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
        doc, binary = verify(Path(temp), archive, args.cache.resolve())
    for name, data in [("records.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", binary)]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        check(data == path.read_bytes(), name)
        print(name, sha(data))
    print("RE-008", SHA)
    for r in doc["records"]:
        print(hex(r["start"]), len(r["relocations"]), "RELAs",
              {k: r["comparison"][k] for k in ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes")})
    print("PASS whole row, byte, prior hash, GOT/PLT, operand and opcode controls")
    print("Unqualified blob 248/249 bytes, local u64 226/229 bytes")
    print({k: v for k, v in doc["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
