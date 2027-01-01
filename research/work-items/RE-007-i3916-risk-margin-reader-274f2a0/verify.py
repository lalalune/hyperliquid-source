#!/usr/bin/env python3
"""RE-007 #3916. Rebuild and compare the unlinked #115 margin reader."""
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x274F2A0, 0x274F2F5
VISITOR, SLOT, CONVERT = 0x1A05030, 0x64E4CE8, 0x3896D80
SHARD = ROOT / "research/byte-windows/fp-risk.json"
COMMAND = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--lib", "--", "-Csave-temps", "-Csymbol-mangling-version=v0"]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp + "/target",
                   CARGO_INCREMENTAL="0", RUSTFLAGS="")
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        run = subprocess.run(COMMAND, env=env, cwd=HERE, capture_output=True, text=True)
        check(run.returncode == 0, run.stderr)
        found = []
        for obj in Path(tmp, "target/release/deps").glob("risk_margin_reader-*.rcgu.o"):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                syms = elf.get_section_by_name(".symtab")
                for sym in syms.iter_symbols():
                    if not sym.name.endswith("18risk_margin_reader4read") or not sym["st_size"]:
                        continue
                    idx = sym["st_shndx"]
                    body = elf.get_section(idx).data()
                    check(sym["st_value"] == 0 and len(body) == sym["st_size"], "split symbol")
                    rels = []
                    for sec in elf.iter_sections():
                        if sec["sh_type"] != "SHT_RELA" or sec["sh_info"] != idx:
                            continue
                        for r in sec.iter_relocations():
                            dest = elf.get_section(sec["sh_link"]).get_symbol(r["r_info_sym"])
                            rels.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                             width=4, addend=r["r_addend"], symbol=dest.name))
                    found.append((sym.name, body, rels))
        check(len(found) == 1, "expected unique reader")
        return found[0]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(data) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(data)}
    fdes = {(r["start"], r["end"]) for r in eh_frame_records(data)[1]}

    def read(section, va, size):
        s = secs[section]
        delta = va - s["address"]
        check(0 <= delta <= s["size"] - size, f"{va:#x} outside {section}")
        pos = s["offset"] + delta
        return data[pos:pos + size]

    dyn = secs[".rela.dyn"]
    slots = {}
    for va, info, addend in struct.iter_unpack("<QQq", read(".rela.dyn", dyn["address"], dyn["size"])):
        if va in (SLOT, 0x641F100):
            check(info == 8 and va not in slots, "expected unique RELATIVE")
            slots[va] = addend
    read(".got", SLOT, 8)
    literal = b"struct MarginTableSerde with 3 elements"
    check(slots[0x641F100] == 0x5CADE7 and
          read(".rodata", 0x5CADE7, len(literal)) == literal, "visitor name")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for start, end, refs in [
        (0x18CA3E0, 0x18CAEEF, {0x18CAB40: START}),
        (START, END, {0x274F2B2: VISITOR, 0x274F2E4: SLOT}),
        (VISITOR, 0x1A06ACD, {0x1A059A7: 0x641F100, 0x1A06387: 0x641F100}),
        (CONVERT, 0x3896EBB, {0x3896DFB: 0x3DB1790, 0x3896E0A: 0x3CC5BD0}),
    ]:
        check((start, end) in fdes, f"wrong FDE {start:#x}")
        for ins in decoder.disasm(read(".text", start, end-start), start):
            if ins.address not in refs:
                continue
            dest = refs.pop(ins.address)
            check(ins.mnemonic == ("lea" if dest == 0x641F100 else "call"), "opcode")
            op = ins.operands[-1]
            if op.type == capstone.CS_OP_IMM:
                address = op.imm
            else:
                check(op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP,
                      "expected RIP-relative reference")
                address = ins.address + ins.size + op.mem.disp
            check(address == dest, "wrong reference")
            print(f"{start:#x} site {ins.address:#x} {ins.bytes.hex()} -> {dest:#x}")
        check(not refs, f"missing sites {refs}")
    return read(".text", START, END-START), slots[SLOT]


def compare(body, rels, original, slot_value):
    check(len(body) == len(original) == END-START, "extent")
    check([(r["offset"], r["kind"], r["width"], r["addend"]) for r in rels]
          == [(19, 4, 4, -4), (70, 9, 4, -4)], "unexpected RELA")
    check(all(part in rels[0]["symbol"] for part in
              ("9rmp_serde6decode", "13ReadRefReaderShEE9any_inner", "16MarginTableSerde",
               "11Deserialize11deserialize9___Visitor")), "visitor symbol")
    check(rels[1]["symbol"].endswith("18risk_margin_reader10take_table"), "conversion symbol")
    check(slot_value == CONVERT, "conversion FDE")
    fields = set()
    for r, dest in zip(rels, (VISITOR, SLOT)):
        pos = r["offset"]
        check(body[pos:pos+4] == bytes(4), "placed operand")
        actual = START + pos + 4 + struct.unpack_from("<i", original, pos)[0]
        check(actual == dest, f"wrong destination at +{pos}")
        fields.update(range(pos, pos+4))
    check(all(a == b for i, (a, b) in enumerate(zip(body, original)) if i not in fields),
          "non-relocation difference")


def controls(body, rels, original, slot):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    for label, args in [
        ("opcode", (flip(body, 0), rels, original, slot)),
        ("truncated", (body[:-1], rels, original, slot)),
        ("placed operand", (flip(body, 19), rels, original, slot)),
        ("visitor displacement", (body, rels, flip(original, 19), slot)),
        ("GOT displacement", (body, rels, flip(original, 70), slot)),
        ("GOT pointee", (body, rels, original, slot+1)),
        ("missing RELA", (body, rels[:1], original, slot)),
        ("wrong visitor", (body, [dict(rels[0], symbol="Other"), rels[1]], original, slot)),
        ("wrong converter", (body, [rels[0], dict(rels[1], symbol="Other")], original, slot)),
    ]:
        try:
            compare(*args)
        except ValueError as exc:
            print("rejected", label, "-", exc)
        else:
            raise ValueError("accepted " + label)


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, version, "Python", sys.version.split()[0],
          "pyelftools", elftools.__version__, "Capstone", capstone.__version__)
    original, slot = target()
    print("two fresh builds:", " ".join(COMMAND))
    sym, body, rels = build()
    check((sym, body, rels) == build(), "nondeterministic")
    compare(body, rels, original, slot)
    controls(body, rels, original, slot)
    raw = sum(a == b for a, b in zip(body, original))
    print("unlinked", body.hex())
    print("target  ", original.hex())
    print(f"raw {raw}/85, non-relocation 77/77, destinations 2/2")
    packet = HERE.relative_to(ROOT).as_posix()
    row = dict(id="node115-risk-margin-reader-274f2a0", component="risk", target="node115",
               label="MarginTable MessagePack snapshot reader (0x274f2a0)",
               start=START, end=END, target_body_sha256=digest(original),
               source_kind="first-party clean-room rebuild",
               boundary_basis="Complete #115 .eh_frame FDE, rustc 1.95.0 unlinked reader, both calls verified",
               evidence=packet + "/records.json",
               source=dict(path=packet + "/body.bin", encoding="binary", offset=0,
                           length=len(body), body_sha256=digest(body)),
               relocations=dict(path=packet + "/records.json", pointer=["relocations"]))
    records = dict(target_sha256=SHA, start=START, end=END, symbol=sym,
                   source_body_sha256=digest(body), target_body_sha256=digest(original),
                   raw_equal_bytes=raw, non_reloc_diffs=0, relocations=rels,
                   destinations=[dict(site=0x274F2B2, fde=VISITOR),
                                 dict(site=0x274F2E4, got=SLOT, fde=CONVERT)])
    evidence = (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()
    shard = json.loads(SHARD.read_text())
    windows = shard["windows"]
    pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
    check(pins[row["source"]["path"]] == digest(body), "source pin")
    stored = (HERE / "records.json").read_bytes()
    check(pins[row["evidence"]] == digest(stored), "evidence pin")
    check((HERE / "body.bin").read_bytes() == body, "committed object")
    # Crate hashes in v0 symbols depend on the checkout path.
    strip = lambda text: re.sub(rb"Cs[0-9A-Za-z]+_", b"Cs_", text)
    check(strip(stored) == strip(evidence), "committed record")
    check(windows.count(row) == 1, "registry")
    subprocess.run([sys.executable, "tools/byte_window_overlaps.py"], cwd=ROOT, check=True)
    print("registry and overlaps OK")


if __name__ == "__main__":
    main()
