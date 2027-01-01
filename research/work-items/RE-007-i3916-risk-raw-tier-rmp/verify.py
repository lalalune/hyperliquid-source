#!/usr/bin/env python3
"""RE-007 #3916. Verify unlinked RawMarginTier code and all outgoing edges."""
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROW, NEWTYPE = 0x535FBC0, 0x52F75B0
CALLS = (0x52FB42C, 0x52FB469, 0x52FB56D)
WRITER = "&mut rmp_serde::encode::FallibleWriter"
SER = f"&mut rmp_serde::encode::Serializer<{WRITER}>"
ENTRY = f"<raw_tier::RawMarginTier as serde_core::ser::Serialize>::serialize::<{SER}>"
NEW = (f"<{SER} as serde_core::ser::Serializer>::serialize_newtype_struct"
       "::<core::num::nonzero::NonZero<u8>>")
TEXT = f"rmp::encode::str::write_str::<{WRITER}>"
UINT = f"rmp::encode::uint::write_uint::<{WRITER}>"
# Offset in the compiler section, target link VA, expected symbol or literal.
ROW_EDGES = [
    (48, 0x57CE100, f"rmp::encode::write_map_len::<{WRITER}>"),
    (95, 0x57CEBA0, f"rmp::encode::write_array_len::<{WRITER}>"),
    (119, 0x924DFE, b"lowerBound"),
    (132, 0x57CF860, TEXT),
    (152, 0x57D00B0, UINT),
    (176, 0x924E08, b"maxLeverage"),
    (189, 0x57CF860, TEXT),
    (206, 0x93A5D1, b"MaxLeverage"),
    (225, NEWTYPE, NEW),
]
NEW_EDGES = [(65, 0x57D00B0, UINT), (123, 0x91B2CB, b"expected tuple")]
ENDS = {ROW: 0x535FCFC, NEWTYPE: 0x52F763D, 0x52FB340: 0x52FB6E7,
        0x57CE100: 0x57CE3DF, 0x57CEBA0: 0x57CEE7F,
        0x57CF860: 0x57CFD11, 0x57D00B0: 0x57D0245}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(name):
    return subprocess.check_output(["c++filt", "-i", name], text=True).strip()


def objects(directory):
    definitions = {}
    for path in directory.glob("raw_tier-*.raw_tier.*-cgu.*.rcgu.o"):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] != "SHN_UNDEF" and sym["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT"):
                definitions.setdefault(sym.name, []).append((elf, sym))

    def resolve(name):
        check(len(definitions.get(name, [])) == 1, "missing or ambiguous definition " + name)
        return definitions[name][0]

    def extract(symbol):
        elf, func = resolve(symbol)
        idx = func["st_shndx"]
        body = elf.get_section(idx).data()
        check(func["st_value"] == 0 and len(body) == func["st_size"], "function section")
        edges = []
        for rels in elf.iter_sections():
            if rels["sh_type"] != "SHT_RELA" or rels["sh_info"] != idx:
                continue
            table = elf.get_section(rels["sh_link"])
            for rel in rels.iter_relocations():
                sym = table.get_symbol(rel["r_info_sym"])
                obj = elf
                if sym["st_shndx"] == "SHN_UNDEF":
                    obj, sym = resolve(sym.name)
                section = obj.get_section(sym["st_shndx"])
                kind = rel["r_info_type"]
                if kind == 2:
                    check(section.name.startswith(".rodata") and sym["st_value"] == 0, "source literal")
                    ref = section.data()
                else:
                    check(kind == 4 and sym["st_info"]["type"] == "STT_FUNC", "source call")
                    ref = demangle(sym.name)
                edges.append((rel["r_offset"], kind, rel["r_addend"], ref))
        return body, sorted(edges)

    names = {demangle(n): n for n in definitions if "RawMarginTier" in n or "serialize_newtype_struct" in n}
    return extract(names[ENTRY]), extract(names[NEW]), extract(names[ENTRY.replace(WRITER, "alloc::vec::Vec<u8>")])


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        env = dict(os.environ, CARGO_HOME=d + "/home", CARGO_TARGET_DIR=d,
                   CARGO_INCREMENTAL="0", RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
               "--", "-Cllvm-args=-import-instr-limit=45"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        return objects(Path(d) / "release/deps")


def dest(body, base, off):
    return base + off + 4 + struct.unpack_from("<i", body, off)[0]


def caller(site, instruction):
    check(instruction[0] == 0xe8 and dest(instruction, site, 1) == ROW, "caller")


def compare(start, spec, obj, captured, literals):
    body, edges = obj
    check(len(body) == len(captured) == ENDS[start] - start, "extent")
    check(len(edges) == len(spec), "RELA count")
    mask = set()
    for (offset, kind, addend, ref), (off, va, expected) in zip(edges, spec):
        literal = isinstance(expected, bytes)
        check((offset, kind, addend) == (off, 2 if literal else 4, -4), "RELA shape")
        check(ref == expected, "source reference")
        check(body[off:off+4] == bytes(4), "placed field")
        check(dest(captured, start, off) == va, "target reference")
        if literal:
            check(literals[va] == ref, "wrong target literal")
        else:
            check(va in ENDS and body[off-1] == 0xe8, "call boundary")
        mask.update(range(off, off+4))
    diffs = [i for i, (x, y) in enumerate(zip(body, captured)) if x != y]
    check(set(diffs) <= mask, "unmasked difference")
    return dict(start=start, end=ENDS[start], source_sha256=sha(body),
                target_body_sha256=sha(captured), raw_equal=len(body)-len(diffs),
                non_relocation_equal=len(body)-len(mask), differing_offsets=diffs,
                relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in edges],
                bindings=[dict(offset=o, target=va, reference=r.decode() if isinstance(r, bytes) else r)
                          for o, va, r in spec])


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def reject(label, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        print("rejected", label, exc)
    else:
        raise ValueError("accepted " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    elf = ELFFile(io.BytesIO(data))

    def read(name, va, size):
        sec = elf.get_section_by_name(name)
        pos = va - sec["sh_addr"]
        check(0 <= pos <= sec.data_size - size, "section")
        pos += sec["sh_offset"]
        return data[pos:pos+size]

    for va, end in ENDS.items():
        check(fdes[va] == end, "FDE")
        print("FDE", hex(va), hex(end))
    for site in CALLS:
        call = read(".text", site, 5)
        check(0x52FB340 <= site <= ENDS[0x52FB340]-5, "caller FDE")
        caller(site, call)
        print(hex(site), call.hex(), "->", hex(ROW))
        reject(hex(site), caller, site, flip(call, 1))

    # Distinguish array and map writers even though both are exactly 735 bytes.
    for va, markers in [(0x57CE100, b"\xdf\x80\xde"), (0x57CEBA0, b"\xdd\x90\xdc")]:
        check(bytes(read(".text", va+i, 1)[0] for i in [24, 32, 126]) == markers, "markers")
    literals = {va: read(".rodata", va, len(r)) for _, va, r in ROW_EDGES + NEW_EDGES
                if isinstance(r, bytes)}
    first = build()
    check(first == build(), "two clean builds disagree")
    row, newtype, twin = first
    results = []
    for va, spec, obj in [(ROW, ROW_EDGES, row), (NEWTYPE, NEW_EDGES, newtype)]:
        captured = read(".text", va, ENDS[va]-va)
        results.append(compare(va, spec, obj, captured, literals))
        print(hex(va), "object", obj[0].hex(), "target", captured.hex())
        for off, dst, ref in spec:
            reject(f"{va:#x}+{off}", compare, va, spec, obj, flip(captured, off), literals)
            if isinstance(ref, bytes):
                bad = dict(literals)
                bad[dst] = flip(bad[dst], 0)
                reject(hex(dst), compare, va, spec, obj, captured, bad)
        reject("opcode", compare, va, spec, (flip(obj[0], 0), obj[1]), captured, literals)
        reject("placed", compare, va, spec, (captured, obj[1]), captured, literals)
        reject("short", compare, va, spec, (obj[0][:-1], obj[1]), captured, literals)

    target = read(".text", ROW, ENDS[ROW]-ROW)
    check(len(twin[0]) == len(row[0]), "twin extent")
    reject("owned Vec", compare, ROW, ROW_EDGES, twin, target, literals)
    reject("same code, wrong symbols", compare, ROW, ROW_EDGES, (row[0], twin[1]), target, literals)
    record = dict(component="risk", target_sha256=SHA, callers=CALLS,
                  **results[0], newtype_dependency=results[1])
    encoded = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    print(encoded.decode())
    for name, contents in [("tier.bin", row[0]), ("records.json", encoded)]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(contents)
        check((HERE / name).read_bytes() == contents, "stale " + name)


if __name__ == "__main__":
    main()
