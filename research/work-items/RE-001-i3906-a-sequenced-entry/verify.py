"""Static comparison of the sequenced L1Map entry in Linux node #115."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = ROOT / "src/node115-base/src"
START, END = 0x3f15740, 0x3f1595f
TREE, RING, MESSAGE, LOCATION, SLOT = 0x370cfd0, 0x454c5e0, 0x7c624d, 0x647dc88, 0x64df770
PANIC = 0x1680bd0
PATH = "base/src/l1_map/entry.rs"
ENTRY = "l1_map::Entry<K,V>::or_insert_with"
BT = "btree::map::entry::VacantEntry<K,V,A>::insert_entry"
DQ = "vec_deque::VecDeque<T,A>::insert_mut"
EXPECT = "core::option::expect_failed"
FIELDS = [(246, 4), (449, 4), (521, 2), (528, 2), (539, 9)]
ID = "node115-foundation-a-sequenced-entry-3f15740"
SHARD = "research/byte-windows/foundation-a-sequenced-entry.json"


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self, path, node=False):
        self.data = path.read_bytes()
        if node:
            check(len(self.data) == 105896032 and digest(self.data) == SHA, "node identity")
        self.sections = {s["name"]: s for s in sections(self.data)}
        self.fdes = {f["start"]: f for f in eh_frame_records(self.data)[1]}
        self.relative = {a: v for a, k, v in self.rela(".rela.dyn") if k == 8}
        if not node:
            self.symbols = {}
            for line in subprocess.check_output(["nm", "-SC", path], text=True).splitlines():
                for suffix in [ENTRY, BT, DQ, EXPECT]:
                    if line.endswith(suffix):
                        check(suffix not in self.symbols, "ambiguous symbol")
                        self.symbols[suffix] = int(line.split()[0], 16)

    def rela(self, name):
        s = self.sections[name]
        return struct.iter_unpack("<QQq", self.data[s["offset"]:s["offset"] + s["size"]])

    def read(self, va, size, name):
        s = self.sections[name]
        pos = va - s["address"]
        check(0 <= pos and pos + size <= s["size"], "address outside " + name)
        i = s["offset"] + pos
        return self.data[i:i + size]

    def body(self, va):
        return self.read(va, self.fdes[va]["end"] - va, ".text")

    def cfi(self, va):
        f = self.fdes[va]
        check(f["lsda"] is None, "unexpected LSDA")
        n = struct.unpack("<I", self.read(f["fde"], 4, ".eh_frame"))[0]
        return self.read(f["fde"] + 16, n - 12, ".eh_frame")

    def fields(self, va):
        return sorted((a - va, k & 0xffffffff) for a, k, _ in self.rela(".rela.text")
                      if va <= a < self.fdes[va]["end"])

    def location(self, va):
        n, line, col = struct.unpack("<QII", self.read(va + 8, 16, ".data.rel.ro"))
        return self.read(self.relative[va], n, ".rodata").decode(), line, col


def destination(code, pc, offset):
    return pc + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def validate_body(code, pc, destinations):
    check(len(code) == END - START, "FDE extent")
    for (offset, _), expected in zip(FIELDS, destinations, strict=True):
        check(destination(code, pc, offset) == expected, f"wrong destination at +{offset}")


def check_data(image, msg, loc, slot, panic):
    check(image.read(msg, 20, ".rodata") == b"Out of bounds access", "message")
    check(image.location(loc) == (PATH, 64, 17), "panic location")
    image.read(slot, 8, ".got")
    check(image.relative[slot] == panic, "expect_failed GOT binding")


def masks(fields):
    return [dict(offset=i, kind=k, width=4, addend=-4) for i, k in fields]


def verify_node(image, src, record):
    body = image.body(START)
    check(record["start"] == START and record["end"] == END and END < 0x4000000, "extent")
    check(record["relocations"] == masks(FIELDS), "relocation set")
    check(record["target_body_sha256"] == digest(body), "node body")
    validate_body(body, START, [TREE, RING, MESSAGE, LOCATION, SLOT])
    check_data(image, MESSAGE, LOCATION, SLOT, PANIC)
    check(record["callee_sha256"] == {hex(a): digest(image.body(a)) for a in (TREE, RING, PANIC)},
          "callee bodies")
    check(record["cfi_sha256"] == digest(image.cfi(START)), "unwind")
    check(record["target_destinations"] == [TREE, RING, MESSAGE, LOCATION, SLOT], "bindings")
    check(record["got_pointee"] == PANIC, "GOT")
    validate_body(src, record["source_va"], record["source_destinations"])
    stats = compare(src, body, record["relocations"])
    check(stats["relocation_qualified"] and stats["non_relocation_bytes"] == 523, "body mismatch")
    check(record["source_body_sha256"] == digest(src), "compiler body")
    check(record["comparison"] == stats, "comparison")


def project():
    # Keep the actual integrated entry operations. The enclosing map uses Rust
    # 2024 let chains, so compile just this Rust 2021-compatible subset.
    text = (BASE / "l1_map.rs").read_text()
    start = text.index("use std::collections")
    decls = text[start:text.index("impl<K: Ord, V> L1Map")]
    methods = text[text.index("impl<'a, K: Ord, V> OccupiedEntry"):text.index("/// Borrow the sorted rows")]
    methods = methods.replace("\n\n    pub fn get_mut", "\n    pub fn get_mut", 1)
    methods = methods.replace('map.get_mut(idx).expect', 'map.get_mut(idx)\n               .expect')
    methods = methods.replace("#[inline]\n    pub fn or_insert_with",
                              "#[inline(never)]\n    pub fn or_insert_with")
    return decls + methods


def compile_probes():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == "rustc 1.95.0 (59807616e 2026-04-14)", "compiler")
    print(version, flush=True)
    work = ROOT / "work" / "foundation-a"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        cwd = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "main.rs"):
            shutil.copy(HERE / name, cwd / name)
        shutil.copy(BASE / "sequenced_entry.rs", cwd)
        (cwd / PATH).parent.mkdir(parents=True)
        (cwd / PATH).write_text(project())
        for units in (1, 16):
            target = "x86_64-unknown-linux-gnu"
            out = work / "foundation-a-sequenced-target"
            env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
            subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                            "-j4", "--target", target, "--", "-C", "link-arg=-Wl,--emit-relocs"],
                           cwd=cwd, env=env, check=True)
            print(f"{units} CGU, edition 2021, ThinLTO, opt 3, checked overflow, tikv-jemallocator 0.6.0", flush=True)
            yield Image(out / target / "release/entry-probe")


def witnesses(node, main, other):
    # These are identification checks only. No callee receives a window.
    for build, name, addr in [(other, BT, TREE), (main, EXPECT, PANIC)]:
        va = build.symbols[name]
        stats = compare(build.body(va), node.body(addr), masks(build.fields(va)))
        check(stats["relocation_qualified"], "callee witness " + name)
        print(f"{name} at {addr:#x} witnessed across {len(node.body(addr))} bytes", flush=True)
    packet = ROOT / "research/work-items/RE-002-node115-sysroot-residual-census"
    row, = [r for r in json.loads((packet / "census.json").read_text())["records"] if r["start"] == RING]
    check(row["demangled"].endswith("::D128b>>::insert_mut"), "deque symbol")
    off = row["source_offset"]
    src = (packet / "bodies.bin").read_bytes()[off:off + row["end"] - RING]
    check(digest(src) == row["source_body_sha256"] and digest(node.body(RING)) == row["target_body_sha256"],
          "deque witness")
    check(compare(src, node.body(RING), row["relocations"])["relocation_qualified"], "deque comparison")
    print(f"{DQ} at {RING:#x} witnessed across {len(src)} bytes (RE-002 unplaced object)", flush=True)


def rebuild(node):
    main, other = compile_probes()
    pc = main.symbols[ENTRY]
    src = main.body(pc)
    check(main.fields(pc) == FIELDS, "linked ELF relocation inventory")
    dest = [destination(src, pc, i) for i, _ in FIELDS]
    check(dest[:2] == [main.symbols[BT], main.symbols[DQ]], "collection symbols")
    check_data(main, *dest[2:], main.symbols[EXPECT])
    check(main.cfi(pc) == node.cfi(START), "CFI")
    witnesses(node, main, other)
    rec = dict(start=START, end=END, source_offset=0, source_va=pc, source_body_sha256=digest(src),
               source_destinations=dest, source_got_pointee=main.symbols[EXPECT],
               target_body_sha256=digest(node.body(START)), target_destinations=[TREE, RING, MESSAGE, LOCATION, SLOT],
               got_pointee=PANIC, bindings=[BT, DQ, "Out of bounds access", PATH + ":64:17", EXPECT],
               callee_sha256={hex(a): digest(node.body(a)) for a in (TREE, RING, PANIC)},
               cfi_sha256=digest(main.cfi(pc)), relocations=masks(FIELDS),
               comparison=compare(src, node.body(START), masks(FIELDS)))
    return src, rec


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", True)
    src, record = rebuild(node)
    verify_node(node, src, record)
    doc = dict(target_sha256=SHA, component="foundation", total_function_windows=None,
               identity=False, records=[record])
    for name, data in [("body.bin", src), ("records.json", (json.dumps(doc, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, name + " replay differs")
    print(f"#115 {SHA} {START:#x}..{END:#x} 543 B, {record['comparison']['raw_equal_bytes']} raw equal", flush=True)
    print("523/523 non-relocation bytes, five bindings and CFI checked. No callee or identity credit.", flush=True)


if __name__ == "__main__":
    run()
