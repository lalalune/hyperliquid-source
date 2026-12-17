#!/usr/bin/env python3
"""RE-004 #3908: compile Vec<TokenInfo>::push and compare it with node #115 0x3d16b90."""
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
START, END = 0x3D16B90, 0x3D16BEC
CALLER = 0x3C491BA
SYMBOL = "push_token"
# Object field offset, ELF relocation type, built symbol (demangled), node #115 destination, how it is checked.
SITES = [
    (25, 9, "<alloc::raw_vec::RawVec<node115_token_info_push::TokenInfo>>::grow_one", 0x64E60A0, "got", 0x43BC830),
    (50, 9, "memcpy", 0x64DF508, "import", "memcpy"),
    (74, 4, "core::ptr::drop_in_place::<node115_token_info_push::TokenInfo>", 0x3D0A840, "fde", None),
    (82, 4, "_Unwind_Resume", 0x63F0A50, "plt", "_Unwind_Resume"),
    (88, 9, "core::panicking::panic_in_cleanup", 0x64DF4C0, "got", 0x1680CAB),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(names):
    out = subprocess.run(["c++filt", "-i"], input="\n".join(names), capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:len(names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        objs = sorted(Path(tmp, "release/deps").glob("node115_token_info_push-*.rcgu.o"))
        check(len(objs) == 1, "one codegen unit expected")
        elf = ELFFile(io.BytesIO(objs[0].read_bytes()))
        symtab = elf.get_section_by_name(".symtab")
        funcs = [s for s in symtab.iter_symbols()
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
        names = demangle([s.name for s in funcs])
        hit = [s for s, n in zip(funcs, names) if n == "node115_token_info_push::" + SYMBOL]
        check(len(hit) == 1, "missing or ambiguous " + SYMBOL)
        sym = hit[0]
        idx, pos, size = sym["st_shndx"], sym["st_value"], sym["st_size"]
        body = elf.get_section(idx).data()[pos:pos + size]
        edges = []
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA" and sec["sh_info"] == idx:
                table = elf.get_section(sec["sh_link"])
                for r in sec.iter_relocations():
                    if pos <= r["r_offset"] < pos + size:
                        target = table.get_symbol(r["r_info_sym"])
                        name = target.name
                        if not name and target["st_info"]["type"] == "STT_SECTION":
                            owner = [f for f in funcs if f["st_shndx"] == target["st_shndx"]]
                            check(len(owner) == 1, "section symbol without one function")
                            name = owner[0].name
                        edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], name))
        edges.sort()
        return body, [(o, t, a, n, d) for (o, t, a, n), d in zip(edges, demangle([e[3] for e in edges]))]


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")

    def read(name, va, size):
        sec = elf.get_section_by_name(name)
        off = va - sec["sh_addr"]
        check(0 <= off <= sec.data_size - size, "section bounds " + name)
        return data[sec["sh_offset"] + off:sec["sh_offset"] + off + size]

    dyn = {p: (i, a) for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    dynsym = elf.get_section(elf.get_section_by_name(".rela.dyn")["sh_link"])
    plt = {p: i for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.plt").data())}
    body = read(".text", START, END - START)
    facts = {}
    for off, _, _, dst, how, want in SITES:
        got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(got == dst, "destination at +%d" % off)
        if how == "got":
            info, addend = dyn[dst]
            check(info == 8 and addend == want and want in fdes, "GOT slot %#x" % dst)
            facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, want)
        elif how == "import":
            info, addend = dyn[dst]
            check(info & 0xFFFFFFFF == 6 and dynsym.get_symbol(info >> 32).name == want, "import " + want)
            facts[off] = "GOT %#x -> GLOB_DAT %s" % (dst, want)
        elif how == "plt":
            stub = read(".plt", dst, 6)
            check(stub[:2] == b"\xff\x25", "PLT stub")
            slot = dst + 6 + struct.unpack_from("<i", stub, 2)[0]
            check(dynsym.get_symbol(plt[slot] >> 32).name == want, "PLT symbol")
            facts[off] = "PLT %#x -> slot %#x JUMP_SLOT %s" % (dst, slot, want)
        else:
            check(dst in fdes, "callee FDE")
            facts[off] = "direct call to FDE %#x..%#x" % (dst, fdes[dst])
    call = read(".text", CALLER, 5)
    check(call[0] == 0xE8 and CALLER + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return body, facts


def compare(body, edges, captured):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, -4) for o, t, *_ in SITES], "relocation layout")
    mask = set()
    for (off, _, _, _, name), site in zip(edges, SITES):
        check(name == site[2], "source callee at +%d: %s" % (off, name))
        check(body[off:off + 4] == bytes(4), "unplaced field")
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, edges, captured):
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +40", body, edges, flip(captured, 40)),
             ("short", body[:-1], edges, captured), ("placed", captured, edges, captured),
             ("missing relocation", body, edges[1:], captured),
             ("other callee", body, edges[:2] + [edges[2][:4] + ("core::ptr::drop_in_place::<u8>",)] + edges[3:], captured)]
    for label, b, e, c in cases:
        try:
            compare(b, e, c)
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
    captured, facts = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured)
    controls(body, edges, captured)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="assets", dependency="rust-alloc", target_sha256=SHA, start=START, end=END,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, caller=CALLER,
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=o, source=e[4], target=facts[o]) for o, e in zip([s[0] for s in SITES], edges)])
    text = json.dumps(record, indent=2) + "\n"
    print(text, end="")
    for name, content in [("body.bin", body), ("records.json", text.encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%d/%d raw equal, %d/%d outside relocation fields" % (record["raw_equal"], len(body),
          record["non_relocation_equal"], record["non_relocation_equal"]))


if __name__ == "__main__":
    main()
