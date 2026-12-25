# SPDX-License-Identifier: MIT
"""Offline TokenGenesis address path check. Run from repository root."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
raw = target.read_bytes()
assert hashlib.sha256(raw).hexdigest() == sha
print("node115", sha)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    for section in [".eh_frame", ".rodata"]:
        s = elf.get_section_by_name(section)
        assert s["sh_addr"] == s["sh_offset"]
    rela = elf.get_section_by_name(".rela.dyn")
    reloc = [add for off, info, add in struct.iter_unpack("<QQq", rela.data())
             if off == 0x64e4d08 and info == 8]
    assert reloc == [0x2eabb50]

root = 0x2759150
edges = {
    root: [0x2268590, 0x22384b0, 0x2228ba0],
    0x2268590: [0x228a720, 0x23863d0, 0x228a720],
    0x22384b0: [0x22877f0, 0x2388170, 0x22877f0],
    0x228a720: [0x22962a0, 0x2296fa0],
    0x22877f0: [0x2296160, 0x2296fa0],
    0x22962a0: [0x25e8bf0],
    0x2228ba0: [0x2387b20, 0x25e8bf0, 0x25e8bf0],
    0x2296fa0: [0x25e9f10, 0x25e9f10],
}
wanted = set(edges).union(*edges.values(), reloc)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
bodies = {}
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        row = line.split()
        start, end = (int(x, 16) for x in row[:2])
        if start not in wanted:
            continue
        fde = int(row[4], 16)
        delta, size = struct.unpack_from("<iI", raw, fde + 8)
        assert fde + 8 + delta == start and start + size == end
        body = bodies[start] = raw[start-bias:end-bias]
        block = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in block.values()) == size
        for i in block.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if start <= dest < end:
                    assert dest in block
        ins.update(block)
        if start in edges:
            calls = [i for i in block.values() if i.mnemonic == "call"
                     and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in edges[start]]
            assert [i.operands[0].imm for i in calls] == edges[start]
            print(f"FDE {start:x}+{size} selected calls",
                  " ".join(f"{i.address:x}->{i.op_str}" for i in calls))
assert set(bodies) == wanted


def show(addr):
    i = ins[addr]
    print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return i


def rip(addr):
    i = show(addr)
    return addr + i.size + i.disp


def check_formatter(blob):
    assert list(md.disasm(blob, 0x229638b))[0].op_str == "esi, 0x2a"


for base, call in [(0x229638b, 0x2296398), (0x2228d0f, 0x2228d22), (0x2228d52, 0x2228d65)]:
    check_formatter(ins[base].bytes)
    assert show(base).operands[1].imm == 42
    assert show(base+5).op_str == "ecx, 0x14"
    assert show(call-3).op_str == "r8d, r8d"
    if call == 0x2296398:
        assert rip(call) == 0x64e4d08
    else:
        assert show(call).op_str == "rbx"
assert rip(0x2228cca) == 0x64e4d08
print("R_X86_64_RELATIVE 64e4d08 -> 2eabb50")
assert show(0x2eabb62).bytes[-2:] == b"0x"
for addr in (0x22962cd, 0x2eabb77, 0x2eabb84, 0x2eabb87, 0x2eabba6,
             0x25e8bfe, 0x25e8c01, 0x25e8c28, 0x25e8c59, 0x229706f,
             0x25e9f18, 0x25e9f21, 0x25e9f23, 0x25e9f3a):
    show(addr)
table = rip(0x2eabb89)
assert table == rip(0x2eabbaa)
digits = raw[table:table+16]
assert digits == b"0123456789abcdef"
print("hex digits", digits)
marker = show(0x25e8c44).operands[1].imm
assert marker == 0xd9 and show(0x25ea014).operands[1].imm == 0xcc

crate = Path("src/node115-assets-token-genesis-ser-mod")
out = Path("work/566").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(out),
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings")
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
for selector in (["--bin", "recon"], ["--example", "genesis_wire"]):
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "-j2", "--locked", "--offline",
                    "--release", "--manifest-path", str(crate/"Cargo.toml"), *selector],
                   env=env, check=True)


def compiled(pattern, name):
    hits = []
    for path in (out/"release").glob(pattern):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            syms = obj.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if not (sym.name.startswith("_RINvXN") and name in sym.name
                        and "9serializeQINt" in sym.name
                        and "10SerializerINt" in sym.name and "3Vech" in sym.name
                        and sym["st_size"]):
                    continue
                sec = obj.get_section(sym["st_shndx"])
                assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                rows = []
                for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    label = ref.name or obj.get_section(ref["st_shndx"]).name
                    if name == "8WireUser" and not rows:
                        data = obj.get_section(ref["st_shndx"]).data()
                        pos = ref["st_value"] + r["r_addend"] + 4
                        assert data[pos:pos+16] == digits
                        label = "hex_table"
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                hits.append((sec.data(), rows))
    (body, rows), = hits
    print(name, len(body), body.hex())
    for off, typ, add, label in rows:
        # Omit build-specific disambiguators, retain helper roles and ELF fields.
        role = next((x for x in ["hex_table", "collect_seq", "do_reserve_and_handle", "write_str",
                                 "from_utf8", "expect_failed", "unwrap_failed", "anon.",
                                 ".rodata", ".data.rel.ro"] if x in label), "other")
        print(f" +{off:x} type={typ} A={add} {role}")
    return body, rows


parent, rows = compiled("deps/recon-*token_genesis_ser*.rcgu.o", "12TokenGenesis")
assert len(parent) == len(bodies[root]) and len(rows) == 11
fields = set()
for off, typ, add, label in rows:
    assert typ in (2, 4) and add == -4
    fields.update(range(off, off+4))
    dest = root + off - add + struct.unpack_from("<i", bodies[root], off)[0]
    if typ == 2:
        assert raw[dest:dest+23] == b"existing_token_balances"
    elif "collect_seq" in label:
        assert dest in edges[root] and "11collect_seq" in label
    else:
        assert "do_reserve_and_handle" in label and dest == 0x231e050
diff = {n for n, (a, b) in enumerate(zip(parent, bodies[root])) if a != b}
assert diff <= fields
print("parent raw unequal", len(diff), "relocation bytes", len(fields), "outside", len(diff-fields))
wire_body, wire_rows = compiled("examples/genesis_wire-*.genesis_wire.*rcgu.o", "8WireUser")
assert any("write_str" in label and typ == 4 for _, typ, _, label in wire_rows)
result = subprocess.check_output([out/"release/examples/genesis_wire"], text=True)
low = bytes.fromhex("00ab" + "00"*17 + "0f")
high = bytes([255])*20


def address(value):
    return bytes([marker, 42]) + b"0x" + bytes(digits[n] for x in value for n in (x >> 4, x & 15))


def expected(storage, mode):
    pair = b"\x92"
    items = [pair + address(high) + b"\xcc\x80", pair + address(low) + b"\x7f"]
    if storage == "tree":
        items.reverse()
    values = [pair + b"".join(items), b"\x91\x92\x01\x02", pair + address(low) + address(high)]
    if mode == "compact":
        return b"\x93" + b"".join(values)
    keys = [b"user_balances", b"existing_token_balances", b"blacklist_users"]
    return b"\x83" + b"".join(bytes([160+len(k)]) + k + v for k, v in zip(keys, values))


def check_wire(storage, mode, encoded):
    assert encoded == expected(storage, mode)


outputs = {(s, m): bytes.fromhex(h) for s, m, h in map(str.split, result.splitlines())}
for storage in ("ring", "tree"):
    old = outputs[storage, "baseline"]
    assert old[3:6] == b"\xdc\x00\x14" and old != expected(storage, "compact")
    print(storage, "baseline", old[:8].hex())
    for mode in ("compact", "named"):
        encoded = outputs[storage, mode]
        check_wire(storage, mode, encoded)
        print(storage, mode, len(encoded), hashlib.sha256(encoded).hexdigest())
bad = bytearray(ins[0x229638b].bytes)
bad[1] ^= 1
try:
    check_formatter(bad)
except AssertionError:
    print("rejected corrupt formatter capacity 43")
else:
    raise AssertionError("corrupt capacity accepted")

damaged = bytearray(outputs["tree", "compact"])
damaged[4] -= 1
try:
    check_wire("tree", "compact", damaged)
except AssertionError:
    print("rejected corrupt MessagePack str8 length 41")
else:
    raise AssertionError("corrupt wire accepted")
