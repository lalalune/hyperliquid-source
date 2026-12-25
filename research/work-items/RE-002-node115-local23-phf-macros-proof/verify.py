"""Offline RE-002 #3929. Run from repository root with Python 3.11+."""
import re
import struct
import tomllib
from hashlib import sha256
from pathlib import Path

from elftools.elf.elffile import ELFFile


def require(ok, label):
    if not ok:
        raise ValueError(label)


db = Path("src/node115-db")
vendor = db / "vendor"
macro = vendor / "phf_macros-0.13.1"
phf = vendor / "phf-0.13.1"
revm = vendor / "revm-bytecode-41.0.0"
inputs = [db / "Cargo.lock", macro / "Cargo.toml", macro / "src/lib.rs",
          phf / "Cargo.toml", phf / "src/lib.rs", phf / "src/map.rs",
          revm / "Cargo.toml", revm / "src/opcode.rs", revm / "src/opcode/parse.rs",
          vendor / "phf_generator-0.13.1/src/lib.rs"]
source_hash = sha256(b"".join(sha256(p.read_bytes()).digest() for p in inputs)).hexdigest()
print("source bundle", source_hash)
require(source_hash == "8c2284e91f0df021ed8b7c672c85e7a3b51a5dda388cdc3731c87e391cd93015", "source bundle")
lock, mc, build, pc, exports, lookup, rc, op, parse, generator = [p.read_text() for p in inputs]
require(tomllib.loads(mc)["lib"]["proc-macro"], "host macro")
require("phf_macros" not in {p["name"] for p in tomllib.loads(lock)["package"]}, "lock")
require("phf" in tomllib.loads(rc)["features"]["parse"] and
        "macros" in tomllib.loads(rc)["dependencies"]["phf"]["features"] and
        "phf_macros" in tomllib.loads(pc)["features"]["macros"], "feature path")
require("pub use phf_macros::phf_map;" in exports and "state.map.iter()" in build
        and "self.map[idx] = Some(key);" in generator
        and "quote!((#key, #value))" in build and "if b == key" in lookup
        and "NAME_TO_OPCODE.get(s).copied()" in parse and "phf::phf_map!" in op,
        "literal key path")
rows = re.findall(r"^    0x([0-9A-F]{2}) => (\w+)\s+=> (.*);", op, re.M)
keys = {int(i, 16): name.encode() for i, name, _ in rows}
push = {int(i, 16): int(re.search(r"immediate_size\((\d+)\)", mods)[1])
        for i, name, mods in rows if re.fullmatch(r"PUSH[1-9]\d*", name)}
require(len(rows) == len(keys) == len(set(keys.values())) == 154 and len(push) == 32,
        "source domain")

with open("artifacts/node/115/hl-node", "rb") as f:
    raw = f.read()
    digest = sha256(raw).hexdigest()
    require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
    print("node115", digest)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata").data()
    rel = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rel["sh_link"])
    slots = {}
    for addr, info, addend in struct.iter_unpack("<QQq", rel.data()):
        if info == 8:
            slots[addr] = addend
        if info & 0xffffffff == 6 and symbols.get_symbol(info >> 32).name == "memcpy":
            memcpy = addr

present = [name.decode() for name in keys.values() if name in ro]
print("rodata substrings", len(present), "of", len(keys), *present)


def missing_push(data):
    return [k for k in push if keys[k] not in data]


require(not missing_push(op.encode()), "source literal control")
missing = missing_push(raw)
print("source 32/32 present, whole ELF missing PUSH keys", len(missing), "of", len(push))
require(len(missing) == 32, "full literal map exclusion")


def code(va, size):
    offset = va - text["sh_addr"]
    require(0 <= offset <= text["sh_size"] - size, "text range")
    pos = text["sh_offset"] + offset
    return raw[pos:pos + size]


def check_push(table, relocs):
    result = []
    for opcode, width in push.items():
        va = relocs[table + opcode * 8]
        data = code(va, 256)
        # cmp rax,1023 / ja rel8 to overflow return, load cursor from rdi+0x118.
        require(data[:11].hex() == "488b4730483dff03000077" and
                data[12:19].hex() == "488b8f18010000", "PUSH prologue")
        end = 12 + struct.unpack_from("b", data, 11)[0] + 3
        advance = bytes.fromhex("48ffc1") if width == 1 else bytes([72, 131, 193, width])
        tail = advance + bytes.fromhex("48898f1801000031c0c3b02dc3")
        require(data[:end].endswith(tail), f"cursor width {keys[opcode].decode()} at {va:#x}")
        result.append((va, data[:end]))
    return result


sites = [0x2962fd5, 0x29a1535, 0x433edfc, 0x434571c, 0x4f00fe2]
copies = []
for site in sites:
    ins = code(site, 26)
    require(ins[:3].hex() == "488d35", "lea rsi")
    table = site + 7 + struct.unpack_from("<i", ins, 3)[0]
    if ins[7:11].hex() == "488dbc24":
        stack = struct.unpack_from("<i", ins, 11)[0]
        n = 15
    else:
        require(ins[7:11].hex() == "488d7c24", "lea rdi")
        stack = struct.unpack_from("b", ins, 11)[0]
        n = 12
    require(ins[n:n+7].hex() == "ba00080000ff15" and
            site + n + 11 + struct.unpack_from("<i", ins, n + 7)[0] == memcpy, "memcpy")
    handlers = [slots[table + 8*i] for i in range(256)]
    require({i for i, ptr in enumerate(handlers) if ptr != handlers[0x0c]} == keys.keys(),
            "non-default domain")
    group = check_push(table, slots)
    copies.append(group)
    print(f"{site:#x} {ins[:n+11].hex()} memcpy@{memcpy:#x} rsp+{stack:#x} <- {table:#x}",
          f"PUSH1={group[0][0]:#x} PUSH32={group[-1][0]:#x}")

for column in zip(*copies):
    require(len({va for va, _ in column}) == 3 and len({body for _, body in column}) == 1,
            "raw PUSH copies")
bodies = b"".join(body for _, body in copies[0])
print("160 slots, 3 identical sets of 32 branch-bounded slices, bytes/set", len(bodies),
      sha256(bodies).hexdigest())
bad = slots.copy()
a, b = table + 8*0x7e, table + 8*0x7f
bad[a], bad[b] = bad[b], bad[a]
try:
    check_push(table, bad)
except ValueError as exc:
    require(str(exc).startswith("cursor width PUSH31 "), "wrong control failure")
    print("rejected swapped RELATIVE addends:", exc)
else:
    raise ValueError("swap survived")
