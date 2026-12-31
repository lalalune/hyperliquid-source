#!/usr/bin/env python3
"""RE-008. Rebuild the common blob reader using the unchanged attachment tests."""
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
PRIOR = HERE.parent/"RE-008-node115-consensus-attachment-reader"
sys.path.insert(0, str(PRIOR))
import replay_attachment as row
from replay_limbs import (ROOT, SHA, FLAGS, CRATE, prepare, Target, Object, MD, check,
                          sha, compare, check_operand)
from linked_inputs import load_registry, registered_body
from references import imports

PINS = {"attach.rs": "2084794e58f2f444e7c3355cc9ba1eb2c4fa947b5ea79ad972ac336b59988996",
        "cases.rs": "16dfe1a898c0507d2174ea829bb5b94597308f6c1dbc5148eea5779993b7923e",
        "records.json": "30f33a4883a39979a455af0ddb17796d081702d9531dce0226a873de5e4536d6"}
BUILD = FLAGS+["--target", row.TRIPLE, "--crate-name=attach", "-Cno-vectorize-slp",
               "-Crelocation-model=pie", "-Ccodegen-units=4", "-Clto=thin",
               "-Zmir-opt-level=1", "--test", "-Csave-temps", "--emit=obj,link"]


def build(dest, archive, cache):
    check(sha((row.HARNESS/"Cargo.lock").read_bytes()) ==
          "2668022de517e8a2aa780f7bdea66385b4cdfd107ec109811698ff67655598ee", "allocator lock")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", row.HARNESS/"Cargo.toml",
                    "-p", "tikv-jemallocator", "--release", "--target", row.TRIPLE, "--offline",
                    "--locked"], env=dict(os.environ, CARGO_TARGET_DIR=str(cache),
                                          CARGO_BUILD_JOBS="2", RUSTFLAGS="-C save-temps"),
                   cwd=ROOT, check=True)
    deps = cache/row.TRIPLE/"release/deps"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    prepare(dest, archive)
    subprocess.run(FLAGS+["--crate-type=rlib", "--crate-name=attachment_reader",
                          "-Cembed-bitcode=yes", "--extern", "node115_u64_reader_state=libreader.rlib",
                          ROOT/"src/node115-attachment-reader/lib.rs"], cwd=dest, check=True)
    for name in ("attach.rs", "cases.rs"):
        shutil.copyfile(PRIOR/name, dest/name)
    args = BUILD+["-Ldependency=.", f"-Ldependency={deps}", "--extern", f"tikv_jemallocator={allocator}"]
    for lib in ("bincode_fork", "reader", "attachment_reader"):
        args += ["--extern", f"{lib}=lib{lib}.rlib"]
    subprocess.run(args+["attach.rs"], cwd=dest, check=True,
                   env=dict(os.environ, RUSTC_BOOTSTRAP="attach"))
    subprocess.run([dest/"attach", "--test-threads=1", "--nocapture"], cwd=dest, check=True)
    objects = [Object(p.read_bytes()) for p in dest.glob("attach.attach.*.rcgu.o")]
    found = {}
    for va, token in [(row.BLOB, "5blobs4blob"), (row.ROW, "6attach6attach"),
                      (row.BYTE, "6attach4byte"), (row.HASH, "15decode_u8_array"),
                      (row.WORD, "6Decode6decode")]:
        candidates = [(obj, n, j) for obj in objects for n, k, j, v, size in obj.syms
                      if k == 2 and token in n and v == 0 and size == len(obj.body(j))]
        found[va], = candidates
    return found


def evaluate(t, objects):
    prior = json.loads((PRIOR/"records.json").read_bytes())
    start = row.BLOB
    dst = t.body(start)
    old = prior["blob"]
    check(old["comparison_mode"] == "extent-mismatch" and old["start"] == start
          and len(bytes.fromhex(old["source_hex"])) == 248 and len(dst) == 249
          and old["target_body_sha256"] == sha(dst), "previous comparison")
    dynamic = imports(t)
    registry = load_registry({row.ROW, row.BYTE, row.WORD, row.HASH, 0x141e264, 0x6355900})
    prior_code = {va: registered_body(registry, t, va) for va in registry}
    for va in (row.ROW, row.BYTE):
        record, code = row.bind(t, objects, dynamic, va)
        check(code == prior_code[va] and record["comparison"]["relocation_qualified"], "parent build")
    check(objects[row.HASH][0].body(objects[row.HASH][2]) == t.body(row.HASH), "hash reader")
    child, word, index = objects[row.WORD]
    scalar = child.body(index)
    check(len(scalar) == 226 and len(t.body(row.WORD)) == 229 and "yNt" in word, "local u64")
    callers = []
    for parent, lea, call in [(row.ROW, 0x55, 0x64), (0x4e05f10, 0xf, 0x19)]:
        body = t.body(parent)
        ins = {i.address-parent: i for i in MD.disasm(body, parent)}
        check(ins[lea].op_str.startswith("rdx,"), "byte callback")
        check_operand(ins[lea], 2, 3, row.BYTE)
        check_operand(ins[call], 4, 1, start)
        callers.append(dict(start=parent, sha256=sha(body), pc=parent+call,
                            callback=ins[lea].bytes.hex(), call=ins[call].bytes.hex()))

    obj, name, section = objects[start]
    src = obj.body(section)
    linked, sites, rel = bytearray(src), [], []
    ins = {i.address-start: i for i in MD.disasm(dst, start)}
    for (pos, typ, addr), (off, kind, add, sym, sid, val) in zip(
            row.LINKS[start], obj.relocs(section), strict=True):
        i = ins[pos]
        check(typ == kind and add == -4 and val == 0 and i.mnemonic == "call"
              and pos+i.size == off+4 and src[off:off+4] == bytes(4), "RELA field")
        check_operand(i, typ, off-pos, addr)
        if addr == row.WORD:
            check(sym.removeprefix(".text.") == word and
                  (not sid or (child is obj and sid == index)), "u64 symbol")
            info = dict(resolved=addr, callee_sha256=sha(t.body(addr)))
        elif addr == row.MEMCPY:
            check(not sid and sym == "memcpy" and dynamic[addr] == (6, 7, sym), "GLOB_DAT")
            info = dict(external=dynamic[addr])
        else:
            dest, token = row.GOT[addr]
            check(not sid and sym.endswith(token) and t.relative[addr] == dest, "relative slot")
            info = dict(resolved=dest, callee_sha256=sha(t.body(dest)))
        struct.pack_into("<i", linked, off, addr+add-start-off)
        rel.append(dict(offset=off, type=typ, width=4, addend=add))
        sites.append(dict(pc=i.address, destination=addr, symbol=sym, **info))
    result = compare(src, dst, rel)
    check(result["relocation_qualified"] and linked == dst, "complete blob")
    for r in rel:
        bad = bytearray(dst)
        bad[r["offset"]] ^= 1
        check(compare(src, bad, rel)["relocation_qualified"] and linked != bad, "operand control")
    bad = bytearray(dst)
    bad[0xc4] ^= 1
    check(not compare(src, bad, rel)["relocation_qualified"], "instruction control")
    rec = dict(name="blob", start=start, end=t.ends[start], source_symbol=name, source_offset=0,
               target_body_sha256=sha(dst), source_body_sha256=sha(src), linked_sha256=sha(linked),
               sites=sites, relocations=rel, comparison=result)
    doc = dict(target_sha256=SHA, build=BUILD, records=[rec], callers=callers,
               checked={hex(v): registry[v]["id"] for v in sorted(registry)},
               local_scalar_hex=scalar.hex(), previous_source_sha256=old["source_body_sha256"])
    return doc, src


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--cache", type=Path, default=ROOT/"work/re008-attach/deps")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, digest in PINS.items():
        check(sha((PRIOR/name).read_bytes()) == digest, name)
    archive = args.archive or next((Path.home()/".cargo/registry/cache").glob(f"*/{CRATE}.crate"))
    target = Target()
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
        doc, raw = evaluate(target, build(Path(folder), archive, args.cache.resolve()))
    for name, data in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        path = HERE/name
        if args.write and not path.exists():
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
    print("node #115", SHA)
    rec, = doc["records"]
    print(f'{row.BLOB:#x} raw {rec["comparison"]["raw_equal_bytes"]}/{len(raw)}, '
          f'{len(rec["sites"])} RELAs, full layout equal')
    print("PASS two caller edges, registered children, GOT, memcpy and corruption controls")
    print("Nested only. Local u64 still 226/229 bytes.")


if __name__ == "__main__":
    main()
