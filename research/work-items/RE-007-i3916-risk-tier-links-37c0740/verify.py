#!/usr/bin/env python3
"""Check the Node #115 snapshot successor fold. Never execute the input."""
import hashlib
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
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x37C0740, 0x37C088B
CMD = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib",
       "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]


def require(condition, error):
    if not condition:
        raise ValueError(error)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/obj",
                   RUSTFLAGS="", CARGO_INCREMENTAL="0")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        run = subprocess.run(CMD, cwd=HERE, env=env, capture_output=True, text=True)
        require(run.returncode == 0, run.stderr)
        results = []
        for obj in Path(tmp, "obj/release/deps").glob("risk_tier_links-*.rcgu.o"):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if not sym["st_size"] or not all(s in sym.name for s in (
                        "4core4iter8adapters3map", "3zip3Zip", "15risk_tier_links4Tier",
                        "5chain5Chain", "4skip4Skip", "4once4Once", "5pairs",
                        "8Iterator4fold", "14extend_trusted")):
                        continue
                    idx = sym["st_shndx"]
                    code = elf.get_section(idx).data()
                    require(sym["st_value"] == 0 and sym["st_size"] == len(code), "symbol extent")
                    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and
                                    s["sh_info"] == idx for s in elf.iter_sections()), "relocations")
                    results.append((sym.name, code))
        require(len(results) == 1, "unique successor fold")
        return results[0]


def check_call(instruction, site, expected):
    require(instruction[:1] == b"\xe8" and len(instruction) == 5, "direct call")
    require(site + 5 + struct.unpack("<i", instruction[1:])[0] == expected, "call target")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "artifact digest")
    text, = [s for s in sections(data) if s["name"] == ".text"]

    def read(va, length):
        offset = va - text["address"]
        require(0 <= offset <= text["size"] - length, "outside .text")
        begin = text["offset"] + offset
        return data[begin:begin + length]

    extents = {(r["start"], r["end"]) for r in eh_frame_records(data)[1]}
    require({(START, END), (0x3896D80, 0x3896EBB), (0x3DB1790, 0x3DB1954)} <= extents,
            "FDE chain")
    for site, dest in [(0x3896DFB, 0x3DB1790), (0x3DB18C1, START)]:
        call = read(site, 5)
        check_call(call, site, dest)
        print(f"call {site:#x} {call.hex()} -> {dest:#x}")
    # Once(None), skip count one, and identical input ranges. These checks
    # are on the caller, outside the fold being compared.
    state = read(0x3896DC2, 47)
    require(state == bytes.fromhex("48c74424080100000048c74424100000000048895c24184889442420"
                                   "48c74424280100000048895c24304889442438"), "iterator state")
    print("0x3896dc2", state.hex())
    return read(START, END-START), read(START+1, END-START), read(0x3DB18C1, 5)


def compare(code, captured):
    require(len(code) == len(captured) == END-START, "length")
    require(code == captured, "raw instruction difference")


def main():
    print(HERE.name, SHA, sys.version.split()[0], "pyelftools", elftools.__version__)
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "toolchain")
    print(version, "two clean builds", " ".join(CMD))
    raw, shifted, call = target()
    name, code = build()
    require((name, code) == build(), "rebuild")
    compare(code, raw)
    for label, fn, args in [
        ("shifted extent", compare, (code, shifted)),
        ("truncated object", compare, (code[:-1], raw)),
        ("changed row advance", compare, (code[:0xd0] + bytes([code[0xd0] ^ 1]) + code[0xd1:], raw)),
        ("call inside fold", check_call, (call, 0x3DB18C1, START+1)),
        ("tail transfer", check_call, (b"\xe9" + call[1:], 0x3DB18C1, START)),
    ]:
        try:
            fn(*args)
        except ValueError as exc:
            print("rejected", label, exc)
        else:
            raise ValueError("missed " + label)
    print("unlinked", code.hex())
    print("target  ", raw.hex())
    record = dict(target_sha256=SHA, start=START, end=END, symbol=name, raw_equal_bytes=len(code),
                  source_sha256=digest(code), target_body_sha256=digest(raw), relocations=[])
    payload = (json.dumps(record, indent=2) + "\n").encode()
    if sys.argv[1:] == ["--write"]:
        (HERE / "body.bin").write_bytes(code)
        (HERE / "records.json").write_bytes(payload)
    require((HERE / "records.json").read_bytes() == payload, "records")
    require((HERE / "body.bin").read_bytes() == code, "body")
    print("331/331 raw equal, zero relocation fields, rust-core dependency")


if __name__ == "__main__":
    main()
