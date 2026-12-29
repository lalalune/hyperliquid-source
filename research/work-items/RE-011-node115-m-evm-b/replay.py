# SPDX-License-Identifier: MIT
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
packet = Path(__file__).parent.relative_to(Path.cwd())
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Root, literal VA, then (registered method FDE, consumer LEAs).
sites = {
    "LEGACY": (0x481406, [(0x22f5960, 0x1f58902, 0x22adea5),
                         (0x44dc370, 0x3ff61f8, 0x43dcd30), (0x5b09790, 0x5abd1c5)]),
    "ACCESS": (0x481441, [(0x22f58a0, 0x1edc876, 0x22ad8a1),
                         (0x44dc410, 0x3fde3de, 0x43e029c), (0x5b09870, 0x5abcd81)]),
    "FEE": (0x48142d, [(0x22f59a0, 0x1e48e1b, 0x22ada41),
                      (0x44dc9d0, 0x40d1d05, 0x43de47c), (0x5b09430, 0x5abd911)]),
    "BLOB": (0x481455, [(0x22f5c00, 0x1edf948, 0x22ad491),
                       (0x44dc4b0, 0x412335e, 0x43df18c), (0x5b09410, 0x5abd3e1)]),
    "AUTH": (0x481469, [(0x22f57c0, 0x1e86db8, 0x22ade11),
                       (0x44dc5d0, 0x40796bf, 0x43dd9dc), (0x5b09550, 0x5abc951)]),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(folder):
    path = Path(folder) / "wire.o"
    subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--emit=obj",
                    "-O", "-C", "panic=abort", packet / "wire.rs", "-o", path], check=True)
    return path.read_bytes()


def follow(section, offset, kind, addend):
    rel = obj.get_section_by_name(".rela" + section.name)
    entry, = rel.iter_relocations()
    assert (entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (offset, kind, addend)
    sym = obj.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"])
    assert sym["st_value"] == 0
    return obj.get_section(sym["st_shndx"])


with tempfile.TemporaryDirectory(dir="work") as first, tempfile.TemporaryDirectory(dir="work") as second:
    compiled = build(first)
    assert compiled == build(second)
obj = ELFFile(io.BytesIO(compiled))
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == digest
elf = ELFFile(io.BytesIO(node))
assert elf["e_machine"] == obj["e_machine"] == "EM_X86_64"
log = [f"node {digest} wire.o twice {sha(compiled)}"]
sections = {name: elf.get_section_by_name(name) for name in [".text", ".rodata", ".data.rel.ro"]}


def read(name, va, size):
    sec = sections[name]
    delta = va - sec["sh_addr"]
    assert 0 <= delta <= sec["sh_size"] - size
    pos = delta + sec["sh_offset"]
    return node[pos:pos + size]


rela = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
slots = {v: (info, add) for v, info, add in rela}
assert len(slots) == len(rela)
fde = {}
with open("work/index/node-115-fde.tsv") as table:
    next(table)
    for line in table:
        a, b, _, sec, *_ = line.split()
        if sec == ".text":
            fde[int(a, 16)] = int(b, 16)
starts = sorted(fde)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def reference(site):
    start = starts[bisect.bisect_right(starts, site) - 1]
    assert site < fde[start]
    code = read(".text", start, fde[start] - start)
    for ins in cs.disasm(code, start):
        if ins.address == site:
            assert ins.mnemonic == "lea" and ins.operands[1].mem.base == X86_REG_RIP
            return start, ins.bytes.hex(), site + ins.size + ins.operands[1].mem.disp
    raise ValueError(hex(site))


def table_at(va):
    return (read(".data.rel.ro", va, 32),
            [(i, *slots[va+i]) for i in range(-7, 32) if va+i in slots])


registry = json.loads(Path("research/data-windows.json").read_text(encoding="utf-8"))
windows = registry["data_windows"][:]
for shard in registry["shards"]:
    if Path(shard) != packet / "candidates.json":
        windows.extend(json.loads(Path(shard).read_text(encoding="utf-8"))["data_windows"])
records, candidates = [], []
raw = bytearray()
for root, (literal, groups) in sites.items():
    anchor = obj.get_section_by_name(".data.rel.ro." + root)
    vt = follow(anchor, 8, 1, 0)
    method = follow(vt, 24, 1, 0)
    string = follow(method, 14, 2, -4)
    body, code, name = vt.data(), method.data(), string.data()
    assert len(body) == 32 and len(code) == 25 and vt["sh_addralign"] == 8
    assert struct.unpack("<4Q", body) == (0, 0, 1, 0)
    assert read(".rodata", literal, len(name)) == name
    assert any(x["address"] == literal and x["size"] == len(name) for x in windows)
    log.append(f"{root} {literal:x} {name!r} raw={body.hex()} obj={code.hex()}")
    for entry, *uses in groups:
        linked = code[:14] + struct.pack("<i", literal - (entry + 18)) + code[18:]
        assert fde[entry] == entry + len(linked)
        assert read(".text", entry, len(linked)) == linked
        assert read(".text", entry+1, len(linked)) != linked
        assert read(".rodata", literal+1, len(name)) != name
        log.append(f"  {entry:x}..{fde[entry]:x} {linked.hex()} shifted method/string rejected")
        found = set()
        for site in uses:
            start, lea, addr = reference(site)
            assert addr % 8 == 0 and addr not in found
            found.add(addr)
            assert not any(x["address"] < addr+32 and x["address"]+x["size"] > addr for x in windows)
            expected = (body, [(24, 8, entry)])
            actual = table_at(addr)
            assert actual == expected
            wrong = next(g[0] for g in groups if g[0] != entry)
            assert (body, [(24, 8, wrong)]) != actual
            assert table_at(addr+8) != expected
            twin = next(v for v in (addr-32, addr+32)
                        if table_at(v)[0] == body and v+24 in slots and slots[v+24][1] != entry)
            assert table_at(twin) != expected
            corrupt = bytearray(actual[0])
            corrupt[16] ^= 1
            assert (corrupt, actual[1]) != expected
            log.append(f"    {start:x}..{fde[start]:x} {site:x}:{lea} -> {addr:x} +18h RELATIVE {entry:x}"
                       f" reject twin {twin:x}->{slots[twin+24][1]:x}, pointer {wrong:x}, +8, align flip")
            index = len(records)
            records.append(dict(address=addr, lea=site, literal=literal, method_sha256=sha(linked),
                                relocations=[dict(offset=24, width=8, kind=8, addend=entry)]))
            candidates.append(dict(
                id=f"node115-evm-wire-diagnostic-{addr:x}", target="node115", component="evm",
                label=name.decode()+" diagnostic vtable", section=".data.rel.ro", address=addr,
                size=32, target_body_sha256=sha(actual[0]),
                source=dict(path=str(packet/"vtables.bin"), encoding="binary", offset=len(raw),
                            length=32, body_sha256=sha(body)),
                source_kind="rustc 1.95.0 wire.rs trait object",
                boundary_basis="Whole Rust input section, LEA to base, sole RELATIVE to complete diagnostic FDE",
                evidence=str(packet/"records.json"),
                relocations=dict(path=str(packet/"records.json"), pointer=["tables", index, "relocations"])))
            raw.extend(body)
        assert found == {v-24 for v, info, add in rela if info == 8 and add == entry}

assert len({r["address"] for r in records}) == 25
log.append("25 tables 800 bytes 25 RELATIVE 15 methods 5 literals no masks")
outputs = {"offline.log": ("\n".join(log)+"\n").encode(), "vtables.bin": raw}
for filename, data in [("records.json", dict(target_sha256=digest, tables=records)),
                       ("candidates.json", dict(schema_version=1, windows=[], data_windows=candidates))]:
    outputs[filename] = (json.dumps(data, indent=2)+"\n").encode()
for filename, data in outputs.items():
    path = packet/filename
    if sys.argv[1:] == ["--record"]:
        path.write_bytes(data)
    assert path.read_bytes() == data, filename
print(log[-1])
