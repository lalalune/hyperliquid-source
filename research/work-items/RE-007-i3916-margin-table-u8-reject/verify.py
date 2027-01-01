#!/usr/bin/env python3
"""RE-007 #3916: compile <MarginTable as Deserialize>::deserialize::<U8Deserializer<_>> and compare it with node #115 0x4d72080."""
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
START, END = 0x4D72080, 0x4D72119
CALLER = 0x47F5F58
CALLER_FDE = (0x47F5E60, 0x47F5FE0)
SYMBOL = ("<node115_risk_margin_table_serde::MarginTable as serde_core::de::Deserialize>::deserialize"
          "::<serde_core::de::value::U8Deserializer<rmp_serde::decode::Error>>")
EXPECTING = b"struct MarginTableSerde"
# Object field offset, ELF relocation type, built symbol (None: compiler data), node #115 destination, check.
SITES = [
    (43, 2, None, 0x649AE18, "expected-vtable"),
    (65, 9, "<serde_core::de::Unexpected as core::fmt::Display>::fmt", 0x64DFED0, "got"),
    (87, 2, "<&dyn serde_core::de::Expected as core::fmt::Display>::fmt", 0x57A6F70, "fde"),
    (99, 2, None, 0x44F07A, "data"),
    (109, 4, "<rmp_serde::decode::Error as serde_core::de::Error>::custom::<core::fmt::Arguments>", 0x4892290, "fde"),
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
                    data = b""
                    check(target["st_info"]["type"] != "STT_SECTION", "section-relative field")
                    if target["st_info"]["type"] == "STT_OBJECT":
                        start = target["st_value"]
                        data = elf.get_section(target["st_shndx"]).data()[start:start + target["st_size"]]
                    edges.append((r["r_offset"] - pos, r["r_info_type"], r["r_addend"], target.name, data))
    edges.sort()
    names = demangle([e[3] for e in edges])
    return body, [(o, t, a, n, d, x) for (o, t, a, n, x), d in zip(edges, names)]


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
        print("clean", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=HERE)
        found, objects = [], {}
        for obj in sorted(Path(tmp, "release/deps").glob("margin_table_u8_reject-*.rcgu.o")):
            data = obj.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            elf = ELFFile(io.BytesIO(data))
            symtab = elf.get_section_by_name(".symtab")
            funcs = [s for s in symtab.iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] != "SHN_UNDEF"]
            for s in symtab.iter_symbols():
                if s["st_info"]["type"] == "STT_OBJECT" and s["st_shndx"] != "SHN_UNDEF":
                    sec = elf.get_section(s["st_shndx"])
                    if sec["sh_type"] != "SHT_NOBITS":
                        objects[s.name] = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
            for sym, name in zip(funcs, demangle([s.name for s in funcs])):
                if name.split(".llvm.")[0] == SYMBOL:
                    found.append(extract(elf, sym))
        check(len(found) == 1, "missing or ambiguous symbol")
        body, edges = found[0]
        return body, [e[:5] + (e[5] or objects.get(e[3], b""),) for e in edges]


def target(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    check(fdes.get(START) == END, "FDE extent")
    check(fdes.get(CALLER_FDE[0]) == CALLER_FDE[1] and CALLER_FDE[0] <= CALLER < CALLER_FDE[1], "caller FDE")

    def read(va, size):
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va and va + size <= seg["p_vaddr"] + seg["p_filesz"]:
                return data[seg["p_offset"] + va - seg["p_vaddr"]:seg["p_offset"] + va - seg["p_vaddr"] + size]
        raise ValueError("unmapped %#x" % va)

    dyn = {p: (i, a) for p, i, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    body = read(START, END - START)
    facts = {}
    for off, _, _, dst, how in SITES:
        got = START + off + 4 + struct.unpack_from("<i", body, off)[0]
        check(got == dst, "destination at +%d" % off)
        if how == "got":
            info, addend = dyn[dst]
            check(info == 8 and addend in fdes, "GOT slot %#x" % dst)
            facts[off] = "GOT %#x -> RELATIVE %#x (FDE start)" % (dst, addend)
        elif how == "fde":
            check(dst in fdes, "callee FDE at +%d" % off)
            facts[off] = "FDE %#x..%#x" % (dst, fdes[dst])
        elif how == "expected-vtable":
            check(read(dst, 24) == struct.pack("<QQQ", 0, 0, 1), "vtable header")
            info, fn = dyn[dst + 24]
            check(info == 8 and fn in fdes, "vtable slot")
            code = read(fn, 23)
            check(code[:14] == bytes.fromhex("488b3e488b4608488b4018488d35") and code[18:] == bytes.fromhex("ba17000000"),
                  "expecting body shape")
            text = fn + 18 + struct.unpack_from("<i", code, 14)[0]
            check(read(text, len(EXPECTING)) == EXPECTING, "expecting text")
            facts[off] = "vtable %#x (0, 0, 1, RELATIVE %#x writing %s)" % (dst, fn, EXPECTING.decode())
        else:
            facts[off] = "data %#x" % dst
    call = read(CALLER, 5)
    check(call[0] == 0xE8 and CALLER + 5 + struct.unpack_from("<i", call, 1)[0] == START, "caller")
    return body, facts, read


def compare(body, edges, captured, read=None):
    check(len(body) == len(captured) == END - START, "extent")
    check([(o, t, a) for o, t, a, *_ in edges] == [(o, t, -4) for o, t, *_ in SITES], "relocation layout")
    mask = set()
    for (off, _, _, raw, name, data), site in zip(edges, SITES):
        if site[2] is None:
            check(raw.startswith("anon."), "compiler data at +%d: %s" % (off, raw))
            if site[4] == "data" and read is not None:
                check(len(data) > 8 and read(site[3], len(data)) == data, "data bytes at +%d" % off)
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
    other = "<rmp_serde::decode::Error as serde_core::de::Error>::custom::<&str>"
    cases = [("opcode +0", flip(body, 0), edges, captured), ("target +30", body, edges, flip(captured, 30)),
             ("target +152", body, edges, flip(captured, 152)), ("short", body[:-1], edges, captured),
             ("placed", captured, edges, captured), ("missing relocation", body, edges[1:], captured),
             ("other callee", body, swap(4, edges[4][:4] + (other, edges[4][5])), captured),
             ("other format pieces", body, swap(3, edges[3][:5] + (edges[3][5][:-1] + b"?",)), captured)]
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
    captured, facts, read = target(data)
    first = build()
    check(first == build(), "two clean builds differ")
    body, edges = first
    diffs = compare(body, edges, captured, read)
    controls(body, edges, captured, read)
    print("object", body.hex())
    print("target", captured.hex())
    record = dict(component="risk", target_sha256=SHA, start=START, end=END, symbol=SYMBOL,
                  source_sha256=sha(body), target_body_sha256=sha(captured),
                  raw_equal=len(body) - len(diffs), non_relocation_equal=len(body) - 4 * len(edges),
                  differing_offsets=diffs, caller=CALLER, caller_fde=list(CALLER_FDE),
                  relocations=[dict(offset=o, width=4, kind=t, addend=a) for o, t, a, *_ in edges],
                  bindings=[dict(offset=e[0], source=e[4] if s[2] else "compiler data, %d bytes" % len(e[5]),
                                 target=facts[e[0]]) for e, s in zip(edges, SITES)],
                  format_pieces_hex=edges[3][5].hex())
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
