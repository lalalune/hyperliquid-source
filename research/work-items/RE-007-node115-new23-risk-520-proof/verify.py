# SPDX-License-Identifier: MIT
"""Run from repository root. Only the independently built Rust tests execute."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
packet = Path(__file__).parent
crate = Path("src/node115-risk-state-codecs")
work = Path("work/520build")
target = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(target).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
tier, peer = 0x469c500, 0x41c7cc0
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
with open("work/index/node-115-fde.tsv") as index:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(index, delimiter="\t")}


def body(start):
    row = rows[start]
    fde = int(row["fde_va"], 16)
    cie = int(row["cie_va"], 16)
    back, delta, size = struct.unpack_from("<IiI", target, fde + 4)
    assert cie == fde + 4 - back and cie in (0xca6ed8, 0x103d604)
    assert target[cie + (16 if cie == 0xca6ed8 else 24)] == 0x1b
    assert fde + 8 + delta == start and start + size == int(row["end_va"], 16)
    assert row["section"] == ".text"
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x})")
    return target[start-4096:start-4096+size]


def decode(start, data):
    ins = {i.address: i for i in decoder.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.op_str.startswith("0x"):
            assert int(i.op_str, 16) in ins
    return ins


for caller, count in [(0x41a29b0, 4), (0x41a73a0, 1)]:
    calls = [i.address for i in decode(caller, body(caller)).values()
             if i.mnemonic == "call" and i.op_str == hex(tier)]
    assert len(calls) == count
    print("calls to RawMarginTier", *map(hex, calls))

# Independent linked artifacts. Do not read tier operands to decide bindings.
bindings = {}
for item, key, token in [
    ("rmp-encode", "node115-w20-rmp-serde-a-3d51450", "10write_uint"),
    ("sort-reverse", "node115-coll-w12-43bd910", "21do_reserve_and_handle"),
]:
    base = packet.parent / f"RE-002-node115-{item}-link"
    doc = json.loads((base / "linked-comparison.json").read_text())
    assert doc["target_sha256"] == digest
    record, = [r for r in doc["records"] if r["id"] == key]
    address = int(key.split("-")[-1], 16)
    symbol = record.get("symbol") or record["source_symbol"]
    assert token in symbol
    off = record["offset"]
    linked = (base / "linked-code.bin").read_bytes()[off:off+record["length"]]
    assert hashlib.sha256(linked).hexdigest() == record["sha256"]
    assert body(address) == linked
    bindings[token] = address
    print(symbol, len(linked), record["sha256"])

cargo = ["cargo", "+1.95.0"]
flags = ["-q", "-j2", "--locked", "--offline", "--manifest-path",
         str(crate / "Cargo.toml"), "--target-dir", str(work)]
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
test = subprocess.run(cargo + ["test", *flags, "-p", "risk_state_codecs", "--test", "margin_tier"],
               check=True, stdout=subprocess.PIPE)
assert b"1 passed" in test.stdout
print("margin_tier_messagepack_boundaries PASS (6 named + 6 compact, zero rejected)")
subprocess.run(cargo + ["build", *flags, "--release", "--bin", "recon"], check=True,
               env=dict(os.environ, RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings"))

objects = sorted((work / "release/deps").glob("recon-*.risk_state_codecs-*.rcgu.o.rcgu.o"))
functions = {}
sizes = {}
for obj in objects:
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_machine"] == "EM_X86_64"
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            name, size = sym.name, sym["st_size"]
            if sym["st_info"]["type"] != "STT_FUNC" or not size:
                continue
            sizes[name] = size
            if "RawMarginTier" in name and "9rmp_serde6encode10Serializer" in name and "3vec3Vech" in name:
                va = tier
            elif "try_for_each" in name and "4Perp" in name and size == 518:
                va = peer
            else:
                continue
            assert va not in functions, name
            section = elf.get_section(sym["st_shndx"])
            assert sym["st_value"] == 0 and section.data_size == size
            rel = elf.get_section_by_name(".rela" + section.name)
            symbols = elf.get_section(rel["sh_link"])
            fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                       symbols.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
            functions[va] = obj, name, section.data(), fields

aliases = {}
for va in [peer, tier]:
    obj, name, raw, fields = functions[va]
    print(hex(va), name)
    print("object", raw.hex())
    native = body(va)
    instructions = decode(va, native)
    assert len(raw) == len(native)
    different = {i for i, (a, b) in enumerate(zip(raw, native)) if a != b}
    covered = set()
    for offset, kind, addend, symbol in fields:
        print(f"+{offset:#x} type={kind} A={addend}", symbol)
        assert kind in (2, 4, 9) and addend == -4
        covered.update(range(offset, offset+4))
        tokens = [t for t in bindings if t in symbol]
        if va == peer and (not tokens or "FallibleWriter" in symbol):
            continue
        token, = tokens
        assert kind == 4 and raw[offset-1:offset+4] == b"\xe8\0\0\0\0"
        if va == peer:
            call = instructions[va+offset-1]
            assert call.mnemonic == "call" and call.op_str == hex(bindings[token])
            aliases[symbol] = bindings[token]
            print("peer", hex(call.address), call.mnemonic, call.op_str, "local helper size", sizes[symbol])
        else:
            assert aliases[symbol] == bindings[token]
    assert not different - covered
    print("different", len(different), "field bytes", len(covered))
assert len(aliases) == 2 and len(fields) == 7 and len(different) == 28


sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
lld = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"


def link(mapping):
    output = work / "tier.elf"
    subset = work / "text.o"
    subprocess.run(["objcopy", "-R", ".eh_frame", "-R", ".gcc_except_table*", obj, subset], check=True)
    with subset.open("rb") as stream:
        assert ELFFile(stream).get_section_by_name(".text." + name).data() == raw
    subprocess.run([lld, "-flavor", "gnu", "--gc-sections", "-e", name,
                    "-Ttext=" + hex(tier), "-o", output, subset,
                    *[f"--defsym={s}={a:#x}" for s, a in mapping.items()]], check=True)
    with output.open("rb") as stream:
        code = ELFFile(stream).get_section_by_name(".text")
        assert code["sh_addr"] == tier and code.data_size == len(native)
        return code.data()


placed = link(aliases)
assert placed == native
print("linked", placed.hex())
for address, ins in instructions.items():
    if ins.mnemonic in ("call", "jne", "movzx", "movabs", "ret") or address in (
            0x469c51d, 0x469c521, 0x469c525, 0x469c554, 0x469c593, 0x469c5c6):
        print(hex(address), ins.bytes.hex(), (ins.mnemonic + " " + ins.op_str).strip())
print("unmasked 502/502")
wrong = link(dict(zip(aliases, reversed(list(aliases.values())))))
bad = [i for i, (x, y) in enumerate(zip(wrong, native)) if x != y]
assert len(bad) == 21 and all(any(off <= i < off+4 for i in bad) for off, *_ in fields)
print("swapped helper bindings rejected", len(bad), "different bytes in 7 fields")
