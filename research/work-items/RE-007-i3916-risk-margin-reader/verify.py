#!/usr/bin/env python3
"""RE-007 #3916. Check one complete reader and its two call operands."""
import hashlib
import io
import json
import os
import re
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

CRATE = Path("src/node115-risk-margin-reader")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38B6670, 0x38B66C5
VISITOR, GOT, CONVERT = 0x3349DC0, 0x64E4CE8, 0x3896D80
EXPECTED = b"struct MarginTableSerde with 3 elements"
MODULE = "node115_risk_margin_reader"
VISITOR_NAME = (
    "<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>"
    "::any_inner::<<node115_risk_margin_table_serde::MarginTableSerde as "
    "serde_core::de::Deserialize>::deserialize::__Visitor>"
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_INCREMENTAL="0",
                   CARGO_TARGET_DIR=str(tmp), RUSTFLAGS="-Csymbol-mangling-version=v0")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--lib", "--offline",
               "--locked", "--manifest-path", str(CRATE / "Cargo.toml")]
        print("clean build", *cmd, flush=True)
        subprocess.run(cmd, check=True, env=env, cwd=ROOT)
        archive = tmp / "release" / f"lib{MODULE}.rlib"
        subprocess.run(["ar", "x", archive], cwd=tmp, check=True)
        matches = []
        definitions = set()
        for obj in tmp.glob("*.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                    continue
                definitions.add(sym.name)
                if not sym.name.endswith("26node115_risk_margin_reader10read_table"):
                    continue
                section = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == section.data_size,
                        "reader must occupy its complete section")
                relas = []
                for rela in elf.iter_sections():
                    if rela["sh_type"] != "SHT_RELA" or rela["sh_info"] != sym["st_shndx"]:
                        continue
                    table = elf.get_section(rela["sh_link"])
                    for r in rela.iter_relocations():
                        name = table.get_symbol(r["r_info_sym"]).name
                        relas.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                matches.append((sym.name, section.data(), sorted(relas)))
        require(len(matches) == 1, "unique reader")
        symbol, body, relas = matches[0]
        require(all(r[3] in definitions for r in relas), "unresolved helper")
        return symbol, body, relas


def destination(body, offset):
    return START + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def compare(body, target, relas):
    require(len(body) == len(target) == END - START, "extent")
    require([r[:3] for r in relas] == [(19, 4, -4), (70, 9, -4)], "RELA shape")
    require([output("c++filt", "-i", r[3]) for r in relas] ==
            [VISITOR_NAME, MODULE + "::convert"], "RELA symbols")
    require(body[18] == 0xE8 and body[68:70] == b"\xff\x15", "call opcodes")
    unmasked = set(range(len(body)))
    for (offset, _, _, _), expected in zip(relas, (VISITOR, GOT)):
        require(body[offset:offset+4] == bytes(4), "placed operand")
        require(destination(target, offset) == expected, "wrong call destination")
        unmasked.difference_update(range(offset, offset+4))
    require(all(body[i] == target[i] for i in unmasked), "non-relocation difference")
    return len(unmasked)


def target_checks(data):
    elf = ELFFile(io.BytesIO(data))
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
    for start, end in [(START, END), (VISITOR, 0x334B85D), (CONVERT, 0x3896EBB),
                       (0x3061760, 0x306226F), (0x4D72020, 0x4D72075)]:
        require(fdes[start] == end, "FDE extent")

    def read(section, va, length):
        sec = elf.get_section_by_name(section)
        delta = va - sec["sh_addr"]
        require(0 <= delta <= sec.data_size - length, "section bounds")
        pos = sec["sh_offset"] + delta
        return data[pos:pos+length]

    def edge(site, opcode, addr):
        raw = read(".text", site, len(opcode)+4)
        require(raw.startswith(opcode) and site+len(raw)+struct.unpack("<i", raw[-4:])[0] == addr,
                "reference mismatch")
        print(hex(site), raw.hex(), "->", hex(addr))

    edge(0x3061EC0, b"\xe8", START)
    edge(0x334A737, b"\x48\x8d\x15", 0x64646E0)
    edge(0x334B117, b"\x48\x8d\x15", 0x64646E0)
    edge(0x3896DFB, b"\xe8", 0x3DB1790)
    edge(0x3896E0A, b"\xe8", 0x3CC5BD0)
    slots = {GOT: CONVERT, 0x64646E0: 0x7956B3}
    dynamic = elf.get_section_by_name(".rela.dyn")
    found = [(addr, kind, value) for addr, kind, value in struct.iter_unpack("<QQq", dynamic.data())
             if addr in slots]
    require(sorted(found) == sorted((k, 8, v) for k, v in slots.items()), "RELATIVE bindings")
    read(".got", GOT, 8)
    require(read(".data.rel.ro", 0x64646E8, 8) == struct.pack("<Q", len(EXPECTED))
            and read(".rodata", 0x7956B3, len(EXPECTED)) == EXPECTED, "visitor literal")
    print("GOT", hex(GOT), "->", hex(CONVERT), "visitor expectation", EXPECTED)
    return read(".text", START, 85), read(".text", 0x4D72020, 85)


def controls(body, target, twin, relas):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    # Replace just the direct edge with a valid call to the other visitor.
    other = target[:19] + struct.pack("<i", 0x4B79C70 - START - 23) + target[23:]
    for name, src, dst, links in [
        ("condition", flip(body, 27), target, relas),
        ("placed", target, target, relas),
        ("other visitor", body, other, relas),
        ("other GOT slot", body, flip(target, 70), relas),
        ("alternate reader", body, twin, relas),
        ("substituted symbol", body, target, [(*relas[0][:3], relas[1][3]), relas[1]]),
        ("missing relocation", body, target, relas[:1]),
    ]:
        try:
            compare(src, dst, links)
        except ValueError as exc:
            print("rejected", name, exc)
        else:
            raise ValueError("control accepted: " + name)


def main():
    require(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == DIGEST, "wrong node")
    rust = output("rustc", "+1.95.0", "-V")
    require(rust.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, DIGEST, rust, "Python", sys.version.split()[0], "pyelftools", elftools.__version__)
    print(output("ar", "--version").splitlines()[0])
    target, twin = target_checks(data)
    first = build()
    require(first == build(), "rebuild disagreement")
    symbol, body, relas = first
    count = compare(body, target, relas)
    controls(body, target, twin, relas)
    record = dict(component="risk", target_sha256=DIGEST, start=START, end=END,
                  symbol=symbol, source_sha256=sha(body), target_body_sha256=sha(target),
                  raw_equal=sum(x == y for x, y in zip(body, target)), non_relocation_equal=count,
                  differing_offsets=[i for i in range(len(body)) if body[i] != target[i]],
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in relas],
                  bindings=[dict(symbol=s, target=destination(target, o)) for o,_,_,s in relas],
                  got_pointee=CONVERT)
    print("object", body.hex(), "\ntarget", target.hex())
    print(json.dumps(record, indent=2, sort_keys=True))
    for name, content in [("reader.bin", body), ("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        # Crate hashes in v0 symbols depend on the checkout path.
        stored, fresh = (re.sub(rb"Cs[0-9A-Za-z]+_", b"Cs_", x) if name.endswith(".json") else x
                         for x in ((HERE / name).read_bytes(), content))
        require(stored == fresh, "stale " + name)


if __name__ == "__main__":
    main()
