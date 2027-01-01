#!/usr/bin/env python3
"""Node #115 RE-007 #3916. Verify RawMarginTier's serde Content projection."""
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
START, END = 0x535FA30, 0x535FBB2
CONTENT = "serde::private::ser::content::"
ERROR = "serde_json::error::Error"
STRUCT = f"{CONTENT}SerializeStruct<{ERROR}>"
ENTRY = ("<tier_content::RawMarginTier as serde_core::ser::Serialize>::serialize"
         f"::<{CONTENT}ContentSerializer<{ERROR}>>")
FIELD = f"<{STRUCT} as serde_core::ser::SerializeStruct>::serialize_field"
DROP = f"core::ptr::drop_in_place::<{CONTENT}Content>"
GOT = {0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30, 0x64DF498: 0x141E264, 0x64DF4C0: 0x1680CAB}
FDE = {START: END, 0x4FE9880: 0x4FE9B9C, 0x4FF0D60: 0x4FF0E7F, 0x4FF09D0: 0x4FF0BCA,
       0x5B20290: 0x5B2067D, 0x53DD1B0: 0x53DD270, 0x6355830: 0x63558F2,
       0x635DE30: 0x635DED5, 0x141E264: 0x141E279, 0x1680CAB: 0x1680CBF}
SITES = [
    (24, 9, 0x64DF480, "_rjem_malloc"),
    (49, 2, 0x924DF1, b"RawMarginTier"),
    (83, 2, 0x924DFE, b"lowerBound"),
    (99, 4, 0x4FF0D60, FIELD + "::<tier_content::Unvalidated<u64>>"),
    (115, 2, 0x924E08, b"maxLeverage"),
    (131, 4, 0x4FF09D0, FIELD + "::<tier_content::Unvalidated<tier_content::MaxLeverage>>"),
    (190, 4, 0x5B20290, DROP),
    (225, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (287, 9, 0x64DF498, "alloc::raw_vec::handle_error"),
    (298, 4, 0x53DD1B0, f"core::ptr::drop_in_place::<{STRUCT}>"),
    (306, 9, 0x64DF4C0, "core::panicking::panic_in_cleanup"),
    (333, 4, 0x5B20290, DROP),
    (368, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (376, 4, 0x63F0A50, "_Unwind_Resume"),
    (382, 9, 0x64DF4C0, "core::panicking::panic_in_cleanup"),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(name):
    return subprocess.check_output(["c++filt", "-i", name], text=True).strip()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp,
                   CARGO_INCREMENTAL="0", RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
               "--", "-Clinker=true", "-Cllvm-args=-inline-threshold=125"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found, sizes = [], {}
        for file in (Path(tmp) / "release/deps").glob("tier_content-*.tier_content.*-cgu.*.rcgu.o"):
            obj = ELFFile(io.BytesIO(file.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    sizes[sym.name] = sym["st_size"]
                    if "RawMarginTier" in sym.name and demangle(sym.name) == ENTRY:
                        found.append((obj, sym))
        (obj, sym), = found
        idx = sym["st_shndx"]
        body = obj.get_section(idx).data()
        check(sym["st_value"] == 0 and len(body) == sym["st_size"], "function section")
        edges = []
        for rels in obj.iter_sections():
            if rels["sh_type"] != "SHT_RELA" or rels["sh_info"] != idx:
                continue
            table = obj.get_section(rels["sh_link"])
            for rel in rels.iter_relocations():
                s = table.get_symbol(rel["r_info_sym"])
                kind = rel["r_info_type"]
                if kind == 2:
                    sec = obj.get_section(s["st_shndx"])
                    check(sec.name.startswith(".rodata") and s["st_value"] == 0, "literal base")
                    ref = sec.data()
                    check(len(ref) == s["st_size"], "literal size")
                else:
                    ref = demangle(s.name)
                    if kind == 4 and ref != "_Unwind_Resume":
                        check(s.name in sizes, "missing definition")
                edges.append((rel["r_offset"], kind, rel["r_addend"], ref, sizes.get(s.name)))
        return body, sorted(edges)


def ptr(data, va, off):
    return va + off + 4 + struct.unpack_from("<i", data, off)[0]


def verify_slots(slots, jump, symbol):
    check(slots == GOT, "GOT bindings")
    check(jump[:2] == b"\xff\x25" and ptr(jump, 0x63F0A50, 2) == 0x64EE178, "PLT jump")
    check(symbol == "_Unwind_Resume", "unwind import")


def caller(data):
    check(data[0] == 0xe8 and ptr(data, 0x4FE9981, 1) == START, "caller")


def target(data):
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    for start, end in FDE.items():
        check(fdes[start] == end, "FDE")
        print("FDE", hex(start), hex(end))
    elf = ELFFile(io.BytesIO(data))

    def read(section, va, n):
        sec = elf.get_section_by_name(section)
        k = va - sec["sh_addr"]
        check(0 <= k <= sec.data_size - n, "bounds " + section)
        k += sec["sh_offset"]
        return data[k:k+n]

    call = read(".text", 0x4FE9981, 5)
    caller(call)
    print("0x4fe9981", call.hex(), "->", hex(START))
    reject("caller", caller, flip(call, 1))
    slots = {}
    for p, info, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if p in GOT:
            read(".got", p, 8)
            check(info == 8 and p not in slots and a in FDE, "GOT RELATIVE")
            slots[p] = a
    jump = read(".plt", 0x63F0A50, 6)
    read(".got.plt", 0x64EE178, 8)
    rels = elf.get_section_by_name(".rela.plt")
    slot, = [r for r in rels.iter_relocations() if r["r_offset"] == 0x64EE178]
    check(slot["r_info_type"] == 7 and slot["r_addend"] == 0, "JUMP_SLOT")
    symbol = elf.get_section(rels["sh_link"]).get_symbol(slot["r_info_sym"]).name
    verify_slots(slots, jump, symbol)
    print("PLT", jump.hex(), symbol)
    reject("jump", verify_slots, slots, flip(jump, 2), symbol)
    reject("import", verify_slots, slots, jump, "wrong")
    for p, a in slots.items():
        print("GOT", hex(p), hex(a))
        bad = slots.copy()
        bad[p] += 1
        reject(hex(p), verify_slots, bad, jump, symbol)

    # Target-side field serializers preserve information lost on the wire.
    for site, va, text in [(0x4FF0DBC, 0x91B781, b"Unvalidated"),
                           (0x4FF0A2A, 0x93A5D1, b"MaxLeverage"),
                           (0x4FF0A7E, 0x91B781, b"Unvalidated")]:
        ins = read(".text", site, 7)
        check(ins[:3] == b"\x48\x8d\x0d" and ptr(ins, site, 3) == va, "field LEA")
        check(read(".rodata", va, len(text)) == text, "newtype name")
        print(hex(site), ins.hex(), text.decode())
    check(read(".text", 0x4FF0D74, 3) == b"\x4c\x8b\x21", "lower qword")
    check(read(".text", 0x4FF09E5, 3) == b"\x0f\xb6\x01", "leverage byte")
    literals = {va: read(".rodata", va, len(ref)) for _, k, va, ref in SITES if k == 2}
    return read(".text", START, END-START), literals


def compare(body, edges, captured, literals):
    check(len(body) == len(captured) == END-START, "extent")
    check(len(edges) == len(SITES), "RELA count")
    mask = set()
    for (o, k, add, ref, _), (offset, kind, va, expected) in zip(edges, SITES):
        check((o, k, add) == (offset, kind, -4), "RELA shape")
        check(ref == expected, "source reference")
        check(body[o:o+4] == bytes(4), "placed field")
        check(ptr(captured, START, o) == va, "target reference")
        if k == 2:
            check(literals[va] == ref, "wrong literal")
        elif k == 4:
            check(body[o-1] == 0xe8 and (va in FDE or va == 0x63F0A50), "direct call")
        else:
            check(body[o-2:o] == b"\xff\x15" and va in GOT, "GOT call")
        mask.update(range(o, o+4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "unmasked difference")
    return diffs


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def reject(label, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        print("rejected", label, exc)
    else:
        raise ValueError("control accepted " + label)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "digest")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    captured, literals = target(data)
    obj = build()
    check(obj == build(), "two clean builds disagree")
    body, edges = obj
    diffs = compare(body, edges, captured, literals)
    for o, k, va, ref in SITES:
        reject(f"+{o}", compare, body, edges, flip(captured, o), literals)
        if k == 2:
            bad = literals.copy()
            bad[va] = flip(bad[va], 0)
            reject(hex(va), compare, body, edges, captured, bad)
    swapped = edges.copy()
    swapped[3] = (*edges[3][:3], edges[5][3], edges[3][4])
    reject("equal-sized field twin", compare, body, swapped, captured, literals)
    reject("opcode", compare, flip(body, 0), edges, captured, literals)
    reject("placed", compare, captured, edges, captured, literals)
    reject("short", compare, body[:-1], edges, captured, literals)
    record = dict(component="risk", target_sha256=SHA, start=START, end=END,
                  caller=0x4FE9981, source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body)-len(diffs), non_relocation_equal=len(body)-4*len(edges),
                  differing_offsets=diffs, got={hex(p): hex(a) for p, a in GOT.items()},
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _, _ in edges],
                  bindings=[dict(offset=o, target=va, reference=r.decode() if k == 2 else r,
                                 built_helper_size=edge[4])
                            for (o, k, va, r), edge in zip(SITES, edges)])
    print("object", body.hex(), "target", captured.hex())
    encoded = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    print(encoded.decode())
    for name, contents in [("tier.bin", body), ("records.json", encoded)]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(contents)
        check((HERE / name).read_bytes() == contents, "stale " + name)


if __name__ == "__main__":
    main()
