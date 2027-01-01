#!/usr/bin/env python3
"""RE-007 #3916. Verify the RawMarginTier writer without executing node 115."""
import hashlib
import json
import os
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
START, END = 0x2897B00, 0x2897D19
UINT, BYTE, RESERVE, NAME = 0x25E9F10, 0x2275170, 0x231E050, 0x601F3A
SITES = {
    0x2897B9E: UINT, 0x2897C03: NAME, 0x2897C1A: BYTE,
    0x2897C75: RESERVE, 0x2897C96: RESERVE, 0x2897CBE: RESERVE,
    0x2897CE3: RESERVE, 0x2897D07: RESERVE,
}
CALLERS = {
    (0x226F270, 0x226F617): [0x226F4CB],
    (0x2273890, 0x2273C37): [0x227397C, 0x22739B9, 0x2273ABD, 0x2273AEB],
}
COMMAND = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
           "--bin", "risk-raw-tier", "--", "-Csymbol-mangling-version=v0", "--emit=obj"]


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
        obj, = Path(tmp, "target/release/deps").glob("risk_raw_tier-*.o")
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            sym, = (s for s in symbols.iter_symbols() if s.name.endswith("13risk_raw_tier6encode"))
            idx = sym["st_shndx"]
            body = elf.get_section(idx).data()
            check(sym["st_value"] == 0 and sym["st_size"] == len(body), "split symbol")
            rels = []
            literal = None
            for section in elf.iter_sections():
                if section["sh_info"] != idx or section["sh_type"] != "SHT_RELA":
                    continue
                for r in section.iter_relocations():
                    dst = elf.get_section(section["sh_link"]).get_symbol(r["r_info_sym"])
                    sec = elf.get_section(dst["st_shndx"])
                    check(dst["st_value"] == 0, "interior symbol")
                    if sec.name.startswith(".rodata."):
                        literal = sec.data()
                    else:
                        check(sec.name.startswith(".text."), "unknown destination")
                    rels.append(dict(offset=r["r_offset"], kind=r["r_info_type"], width=4,
                                     addend=r["r_addend"], symbol=sec.name))
            return sym.name, body, rels, literal


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(data) == SHA, "target digest")
    secs = {s["name"]: s for s in sections(data)}
    fdes = {(r["start"], r["end"]) for r in eh_frame_records(data)[1]}

    def read(section, va, size):
        s = secs[section]
        delta = va - s["address"]
        check(0 <= delta <= s["size"] - size, f"{va:#x} outside {section}")
        pos = s["offset"] + delta
        return data[pos:pos + size]

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def instructions(start, end):
        check((start, end) in fdes, f"wrong FDE {start:#x}")
        code = read(".text", start, end-start)
        insns = list(decoder.disasm(code, start))
        check(sum(i.size for i in insns) == len(code), "incomplete decode")
        print(f"FDE {start:#x}..{end:#x}", digest(code))
        return insns

    def calls(insns):
        return {i.address: i.operands[0].imm for i in insns
                if i.mnemonic == "call" and i.operands[0].type == capstone.CS_OP_IMM}

    for extent, sites in CALLERS.items():
        incoming = calls(instructions(*extent))
        check([a for a, b in incoming.items() if b == START] == sites, "incoming calls")
        for a in sites:
            print(f"{a:#x}", read(".text", a, 5).hex(), "->", hex(START))

    row = instructions(START, END)
    check(calls(row) == {a: b for a, b in SITES.items() if b != NAME}, "outgoing calls")
    for ins in row:
        if ins.address in SITES:
            dest = SITES[ins.address]
            if dest == NAME:
                check(ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP
                      and ins.address + ins.size + ins.disp == NAME, "name load")
            print(f"{ins.address:#x}", ins.bytes.hex(), "->", hex(dest))

    # Additional helper signatures. These bodies do not receive byte credit.
    byte = instructions(BYTE, 0x22751FD)
    check(calls(byte) == {0x22751B0: UINT}, "newtype delegate")
    check(read(".text", 0x22751A7, 4).hex() == "410fb610", "leverage width")
    check(read(".rodata", 0x5F1354, 14) == b"expected tuple", "extension error")
    check(0x22751EF + struct.unpack("<i", read(".text", 0x22751EB, 4))[0] == 0x5F1354,
          "extension error reference")
    uint = instructions(UINT, 0x25EA295)
    check(list(calls(uint).values()) == [RESERVE] * 9, "shared reserve")
    check([i.op_str for i in uint if i.mnemonic == "cmp" and i.op_str.startswith("rdx, ")]
          == ["rdx, 0x100", "rdx, 0x10000"], "unsigned boundaries")
    instructions(RESERVE, 0x231E0DE)
    check(read(".text", 0x231E067, 5).hex() == "4801f272f3", "checked reserve length")
    return read(".text", START, END-START), read(".rodata", NAME, 11)


def compare(body, rels, literal, original, name):
    check(len(body) == len(original) == END-START, "extent")
    check(literal == name == b"MaxLeverage", "name mismatch")
    check(len(rels) == len(SITES), "RELA count")
    fields = set()
    symbols = {}
    for r, (site, dest) in zip(rels, SITES.items()):
        pos = site - START + (3 if dest == NAME else 1)
        check((r["offset"], r["kind"], r["width"], r["addend"]) ==
              (pos, 2 if dest == NAME else 4, 4, -4), "RELA shape")
        symbol = r["symbol"]
        fragments = {NAME: [".rodata."], BYTE: ["13risk_raw_tier14serialize_byte"],
                     UINT: ["3rmp6encode4uint10write_uint", "5alloc3vec3Vech"],
                     RESERVE: ["5alloc7raw_vec", "7reserve21do_reserve_and_handle", "6Global"]}
        check(all(f in symbol for f in fragments[dest]), "wrong callee or data section")
        check(symbols.setdefault(dest, symbol) == symbol, "inconsistent binding")
        check(body[pos:pos+4] == bytes(4), "placed operand")
        actual = START + pos + 4 + struct.unpack_from("<i", original, pos)[0]
        check(actual == dest, f"wrong destination at +{pos}")
        fields.update(range(pos, pos+4))
    check(all(a == b for i, (a, b) in enumerate(zip(body, original)) if i not in fields),
          "non-relocation difference")
    return len(body) - len(fields)


def controls(body, rels, literal, original, name):
    def flip(data, i):
        return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]

    def reject(label, *args):
        try:
            compare(*args)
        except ValueError as exc:
            print("rejected", label, "-", exc)
            return
        raise ValueError("accepted " + label)

    reject("opcode", flip(body, 0), rels, literal, original, name)
    reject("short", body[:-1], rels, literal, original, name)
    reject("placed", flip(body, 159), rels, literal, original, name)
    reject("missing RELA", body, rels[:-1], literal, original, name)
    reject("literal", body, rels, flip(literal, 0), original, name)
    reject("wrong symbol", body, [dict(rels[0], symbol=rels[2]["symbol"]), *rels[1:]],
           literal, original, name)
    for r in rels:
        pos = r["offset"]
        reject(f"disp +{pos}", body, rels, literal, flip(original, pos), name)
    twin = bytearray(original)
    struct.pack_into("<i", twin, 159, BYTE - (START + 163))
    reject("different valid FDE", body, rels, literal, twin, name)


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version.startswith("rustc 1.95.0 "), "toolchain")
    print(HERE.name, SHA, version, "Python", sys.version.split()[0],
          "pyelftools", elftools.__version__, "Capstone", capstone.__version__)
    original, name = target()
    print("two fresh builds:", " ".join(COMMAND))
    sym, body, rels, literal = build()
    check((sym, body, rels, literal) == build(), "nondeterministic")
    count = compare(body, rels, literal, original, name)
    controls(body, rels, literal, original, name)
    raw = sum(a == b for a, b in zip(body, original))
    print("unlinked", body.hex())
    print("target  ", original.hex())
    print(f"raw {raw}/537, non-relocation {count}/{count}, destinations 8/8")
    packet = HERE.relative_to(ROOT).as_posix()
    row = dict(id="node115-risk-raw-tier-2897b00", component="risk", target="node115",
               label="RawMarginTier MessagePack Vec writer (0x2897b00)",
               start=START, end=END, target_body_sha256=digest(original),
               source_kind="first-party clean-room rebuild",
               boundary_basis="Complete #115 .eh_frame FDE, rustc 1.95.0 unlinked writer, seven calls and newtype name verified",
               evidence=packet + "/records.json",
               source=dict(path=packet + "/body.bin", encoding="binary", offset=0,
                           length=len(body), body_sha256=digest(body)),
               relocations=dict(path=packet + "/records.json", pointer=["relocations"]))
    records = dict(target_sha256=SHA, start=START, end=END, symbol=sym,
                   source_body_sha256=digest(body), target_body_sha256=digest(original),
                   raw_equal_bytes=raw, non_reloc_diffs=0, relocations=rels,
                   destinations=[dict(site=a, destination=b) for a, b in SITES.items()],
                   name=literal.decode(), incoming=list(CALLERS.values()))
    evidence = (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()
    shard = ROOT / "research/byte-windows/fp-risk.json"
    windows = json.loads(shard.read_text())["windows"]
    pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
    check(pins[row["source"]["path"]] == digest(body), "source pin")
    check(pins[row["evidence"]] == digest(evidence), "evidence pin")
    check((HERE / "body.bin").read_bytes() == body, "committed object")
    check((HERE / "records.json").read_bytes() == evidence, "committed record")
    check(windows.count(row) == 1, "registry")
    subprocess.run([sys.executable, "tools/byte_window_overlaps.py"], cwd=ROOT, check=True)
    print("registry and overlaps OK")


if __name__ == "__main__":
    main()
