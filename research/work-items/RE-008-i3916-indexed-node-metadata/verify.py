#!/usr/bin/env python3
"""RE-008 #3916: compile a NodeMetadata-only indexed artifact Deserialize and compare it with node #115 0x57c3920."""
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x57C3920, 0x57C3A51
CALLER = 0x50D9F55
SYMBOL = ("<indexed_node_metadata::IndexedNodeMetadata as serde_core::de::Deserialize>::deserialize"
          "::<serde_json::value::Value>")
FIELD_NAMES = [b"hyperliquid_index", b"c"]
# Object field offset, ELF relocation type, built symbol (None: compiler data), node #115 destination, check.
SITES = [
    (18, 2, None, 0x935F75, "data"),
    (25, 2, None, 0x64B0998, "fields"),
    (49, 4, "<serde_json::value::Value as serde_core::de::Deserializer>::deserialize_struct::<<node_artifacts::"
            "IndexedArtifactSerde as serde_core::de::Deserialize>::deserialize::__Visitor>", 0x4D51EC0, "fde"),
    (111, 9, "memcpy", 0x64DF508, "import"),
    (183, 2, None, 0x935F9B, "data"),
    (193, 4, "<serde_json::error::Error as serde_core::de::Error>::custom::<&str>", 0x4FB4000, "fde"),
    (233, 4, "<alloc::collections::btree::map::BTreeMap<node_artifacts::Address, node_artifacts::Address>"
             " as core::ops::drop::Drop>::drop", 0x5245460, "fde"),
    (258, 9, "_rjem_sdallocx", 0x64DF4A0, "got"),
    (287, 4, "core::ptr::drop_in_place::<node_artifacts::IndexedArtifactContentSerde>", 0x57D7560, "fde"),
    (295, 4, "_Unwind_Resume", 0x63F0A50, "plt"),
    (301, 9, "core::panicking::panic_in_cleanup", 0x64DF4C0, "got"),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:len(names)]


def extract(elf, sym):
    idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
    body = elf.get_section(idx).data()[pos:pos + size]
    edges = []
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
            table = elf.get_section(sec["sh_link"])
            for r in sec.iter_relocations():
                if pos <= r["r_offset"] < pos + size:
                    target = table.get_symbol(r["r_info_sym"])
                    check(target["st_info"]["type"] != "STT_SECTION", "section-relative field")
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], target.name))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, n, d) for (o, t, a, n), d in zip(edges, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps -Clinker=true")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", "x86_64-unknown-linux-gnu"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found, objects = [], {}
        for obj in sorted(Path(tmp, "x86_64-unknown-linux-gnu/release/deps").glob("indexed_node_metadata-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            for s in symtab.iter_symbols():
                if s["st_info"]["type"] == "STT_OBJECT" and s["st_shndx"] != "SHN_UNDEF":
                    sec = elf.get_section(s["st_shndx"])
                    if sec["sh_type"] != "SHT_NOBITS":
                        objects[s.name] = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name.split(".llvm.")[0] == SYMBOL:
                    found.append(extract(elf, sym))
        check(len(found) == 1, "missing or ambiguous symbol")
        body, edges = found[0]
        return body, [e + (objects.get(e[3], b""),) for e in edges]


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")
    owner = [(a, b) for a, b in fdes.items() if a <= CALLER < b]
    check(len(owner) == 1, "caller FDE")

    def read(va, size):
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                return data[seg["p_offset"] + va - seg["p_vaddr"]:seg["p_offset"] + va - seg["p_vaddr"] + size]
        raise ValueError("unmapped %#x" % va)

    rela = elf.get_section_by_name(".rela.dyn")
    dyn = {p: (i, a) for p, i, a in struct.iter_unpack("<QQq", rela.data())}
    dynsym = elf.get_section(rela["sh_link"])
    plt = {p: i for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.plt").data())}
    body = read(START, END - START)
    facts = {}
    for off, _, want, dst, how in SITES:
        got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(got == dst, "destination at +%d" % off)
        if how == "got":
            info, addend = dyn[dst]
            check(info == 8 and addend in fdes, "GOT slot %#x" % dst)
            facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, addend)
        elif how == "import":
            info, _ = dyn[dst]
            check(info & 0xFFFFFFFF == 6 and dynsym.get_symbol(info >> 32).name == want, "import " + want)
            facts[off] = "GOT %#x -> GLOB_DAT %s" % (dst, want)
        elif how == "plt":
            stub = read(dst, 6)
            check(stub[:2] == b"\xff\x25", "PLT stub")
            slot = dst + 6 + struct.unpack_from("<i", stub, 2)[0]
            check(dynsym.get_symbol(plt[slot] >> 32).name == want, "PLT symbol")
            facts[off] = "PLT %#x -> slot %#x JUMP_SLOT %s" % (dst, slot, want)
        elif how == "fde":
            check(dst in fdes, "callee FDE at +%d" % off)
            facts[off] = "FDE %#x..%#x" % (dst, fdes[dst])
        elif how == "fields":
            names = []
            for k, name in enumerate(FIELD_NAMES):
                info, ptr = dyn[dst + 16 * k]
                check(info == 8 and struct.unpack("<Q", read(dst + 16 * k + 8, 8))[0] == len(name), "field slot %d" % k)
                check(read(ptr, len(name)) == name, "field name %d" % k)
                names.append("%s@%#x" % (name.decode(), ptr))
            facts[off] = "field table %#x: %s" % (dst, ", ".join(names))
        else:
            facts[off] = "data %#x" % dst
    call = read(CALLER, 5)
    check(call[0] == 0xE8 and CALLER + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return body, facts, read, owner[0]


def compare(body, edges, captured, read=None):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, -4) for o, t, *_ in SITES], "relocation layout")
    mask = set()
    for (off, _, _, raw, name, data), site in zip(edges, SITES):
        if site[2] is None:
            check(raw.startswith("anon."), "compiler data at +%d: %s" % (off, raw))
            if site[4] == "data" and read is not None:
                check(len(data) > 8 and read(site[3], len(data)) == data, "data bytes at +%d" % off)
            if site[4] == "fields":
                lens = [struct.unpack_from("<Q", data, 16 * k + 8)[0] if len(data) >= 16 * k + 16 else -1
                        for k in range(len(FIELD_NAMES))]
                check(len(data) == 16 * len(FIELD_NAMES) and lens == [len(n) for n in FIELD_NAMES], "field table")
        else:
            check(name == site[2], "source symbol at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured, read):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    swap = lambda i, e: edges[:i] + [e] + edges[i + 1:]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +100", body, edges, flip(captured, 100)),
             ("target +292", body, edges, flip(captured, 292)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(5, edges[5][:4] + ("serde_json::error::Error::syntax",) + edges[5][5:]), captured),
             ("other message", body, swap(4, edges[4][:5] + (b"invalid contenT",)), captured),
             ("other field table", body, swap(1, edges[1][:5] + (edges[1][5][:-8] + struct.pack("<Q", 2),)), captured)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c, read)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("control accepted: " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "node digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, facts, read, owner = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured, read)
    controls(body, edges, captured, read)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="node-runtime", target_sha256=SHA, start=START, end=END, symbol=SYMBOL,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, caller=CALLER, caller_fde=list(owner),
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[4] if s[2] else "compiler data, %d bytes" % len(e[5]),
                                 target=facts[e[0]]) for e, s in zip(edges, SITES)],
                  data_hex={str(e[0]): e[5].hex() for e, s in zip(edges, SITES) if s[2] is None})
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%d/%d raw equal, %d/%d outside relocation fields" % (record["raw_equal"], len(body),
          record["non_relocation_equal"], record["non_relocation_equal"]))


if __name__ == "__main__":
    main()
