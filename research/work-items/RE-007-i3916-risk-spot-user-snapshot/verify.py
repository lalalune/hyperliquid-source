#!/usr/bin/env python3
"""Compare the spot user map snapshot FDE, including its external references."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

CRATE = "src/node115-risk-spot-user-snapshot"
START, END = 0x3BF5FC0, 0x3BF61CA
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Offset, ELF x86-64 relocation type, target VA, expected built symbol.
SITES = [
    (77, 9, 0x64DFB50, "memcmp"),
    (250, 4, 0x4551930, "<alloc::collections::vec_deque::VecDeque<([u8; 20], spot::Map<u64, u64>)>>"
     "::binary_search_by::<<spot::Map<[u8; 20], spot::Map<u64, u64>>>::get::{closure#0}>"),
    (329, 4, 0x4585ED0, "<alloc::collections::vec_deque::VecDeque<(u64, u64)> as core::clone::Clone>::clone"),
    (433, 4, 0x39290B0, "<alloc::collections::btree::map::BTreeMap<_, _, _> as core::clone::Clone>"
     "::clone::clone_subtree::<u64, u64, alloc::alloc::Global>"),
    (512, 2, 0x646F278, "Location"),
    (518, 9, 0x64DF830, "core::option::unwrap_failed"),
]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(name):
    return subprocess.check_output(["c++filt", "-i", name], text=True).strip()


def extract(elf, sym):
    section = elf.get_section(sym["st_shndx"])
    pos = sym["st_value"]
    end = pos + sym["st_size"]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] != "SHT_RELA" or sec["sh_info"] != sym["st_shndx"]:
            continue
        table = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            if pos <= r["r_offset"] < end:
                edges.append((r["r_offset"]-pos, r["r_info_type"], r["r_addend"],
                              table.get_symbol(r["r_info_sym"]).name))
    return section.data()[pos:end], sorted(edges)


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_HOME=str(tmp/"home"), CARGO_TARGET_DIR=str(tmp),
                   CARGO_INCREMENTAL="0", RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
               "--manifest-path", CRATE + "/Cargo.toml"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=ROOT)
        defs = {}
        for file in (tmp/"release/deps").glob("spot-*.spot.*-cgu.*.rcgu.o"):
            elf = ELFFile(io.BytesIO(file.read_bytes()))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_shndx"] != "SHN_UNDEF" and sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                    defs.setdefault(sym.name, []).append((elf, sym))

        def unique(name):
            check(len(defs.get(name, [])) == 1, "ambiguous or missing definition " + name)
            return extract(*defs[name][0])

        name, = [s for s in defs if s.endswith("4spot8snapshot")]
        body, edges = unique(name)
        check(demangle(name) == "spot::snapshot", "wrong function")
        check(len(edges) == len(SITES), "RELA count")
        for (off, kind, add, symbol), (offset, typ, _, expected) in zip(edges, SITES):
            check((off, kind, add) == (offset, typ, -4), "RELA shape")
            if kind == 4:
                unique(symbol)
            if kind != 2:
                check(demangle(symbol) == expected, "different source callee")
        loc, pointers = unique(edges[4][3])
        check(len(loc) == 24 and len(pointers) == 1 and pointers[0][:3] == (0, 1, 0),
              "Location path must have one absolute pointer")
        path, refs = unique(pointers[0][3])
        length, line, col = struct.unpack_from("<QII", loc, 8)
        check(not refs and len(path) >= length, "Location path length")
        return body, edges, (path[:length], line, col)


def rel32(data, offset, base):
    return base + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    for start, end in [(START, END), (0x296A390, 0x296CF96), (0x4551930, 0x4551AF7),
                       (0x4585ED0, 0x4586254), (0x39290B0, 0x3929422), (0x1680C10, 0x1680C29)]:
        check(fdes[start] == end, "wrong FDE")
        print("FDE", hex(start), hex(end))

    def read(name, addr, size):
        sec = elf.get_section_by_name(name)
        delta = addr - sec["sh_addr"]
        check(0 <= delta <= sec.data_size - size, "section bounds")
        pos = sec["sh_offset"] + delta
        return data[pos:pos+size]

    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {0x64E6D18: START, 0x64DF830: 0x1680C10, 0x646F278: 0x4449E9}
    entries = [(p, info, a) for p, info, a in struct.iter_unpack("<QQq", dyn.data())
               if p in slots or p == 0x64DFB50]
    check(len(entries) == 4, "dynamic slots")
    for p, info, a in entries:
        if p != 0x646F278:
            read(".got", p, 8)
        if p in slots:
            check(info == 8 and slots[p] == a, "RELATIVE pointer")
        else:
            sym = elf.get_section(dyn["sh_link"]).get_symbol(info >> 32)
            check(info & 0xFFFFFFFF == 6 and sym.name == "memcmp" and a == 0, "memcmp import")
    call = read(".text", 0x296A781, 6)
    check(call[:2] == b"\xff\x15" and rel32(call, 2, 0x296A781) == 0x64E6D18, "caller")
    print("0x296a781", call.hex(), "via 0x64e6d18")
    panic = read(".text", 0x1680C17, 12)
    text = b"called `Option::unwrap()` on a `None` value"
    check(panic[:3] == b"\x48\x8d\x3d" and rel32(panic, 3, 0x1680C17) == 0x46E992
          and panic[7:] == b"\xbe" + struct.pack("<I", len(text))
          and read(".rodata", 0x46E992, len(text)) == text, "unwrap helper")
    length, line, col = struct.unpack("<QII", read(".data.rel.ro", 0x646F280, 16))
    path = read(".rodata", 0x4449E9, length)
    return read(".text", START, END-START), (path, line, col)


def compare(body, captured, source_loc, target_loc):
    check(len(body) == len(captured) == END - START, "extent")
    check(source_loc == target_loc and target_loc[1:] == (306, 46), "Location")
    mask = set()
    for off, _, va, _ in SITES:
        check(body[off:off+4] == bytes(4), "placed field")
        check(rel32(captured, off, START) == va, "wrong destination")
        mask.update(range(off, off+4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "unmasked difference")
    return diffs


def controls(body, captured, loc):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    cases = [(f"edge +{i}", body, flip(captured, i), loc) for i, *_ in SITES]
    cases += [("wrong offset", flip(body, 26), captured, loc),
              ("placed", captured, captured, loc),
              ("extent", body[:-1], captured, loc),
              ("wrong path", body, captured, (flip(loc[0], 0), *loc[1:])),
              ("wrong column", body, captured, (loc[0], loc[1], 47))]
    for label, src, dst, where in cases:
        try:
            compare(src, dst, where, loc)
        except ValueError as exc:
            print("rejected", label, exc)
        else:
            raise ValueError("control accepted " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT/"work").mkdir(exist_ok=True)
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, target_loc = target(data)
    first = build()
    check(first == build(), "rebuild disagreement")
    body, edges, source_loc = first
    diffs = compare(body, captured, source_loc, target_loc)
    controls(body, captured, source_loc)
    record = dict(component="risk", target_sha256=SHA, start=START, end=END,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body)-len(diffs), non_relocation_equal=len(body)-4*len(edges),
                  differing_offsets=diffs, location=[source_loc[0].decode(), *source_loc[1:]],
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in edges],
                  bindings=[dict(symbol=s, target=rel32(captured, o, START)) for o,_,_,s in edges])
    print("object", body.hex())
    print("target", captured.hex())
    print(json.dumps(record, indent=2))
    for name, content in [("snapshot.bin", body), ("records.json", (json.dumps(record, indent=2)+"\n").encode())]:
        if "--write" in sys.argv:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, "stale " + name)


if __name__ == "__main__":
    main()
