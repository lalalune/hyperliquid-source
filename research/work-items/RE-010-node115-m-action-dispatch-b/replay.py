"""Static #115 comparison. Run at repository root with Python assertions enabled."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
work = Path("work/m-action-dispatch-b")
work.mkdir(parents=True, exist_ok=True)
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
base = 0x64aa698
path = 0x44e31f
callsite, empty = 0x64aa6c0, 0x64aa750
# Input layout hypotheses, ordered by the Rust FnOnce and FnMut slots.
tables = {
    "class": (base, 0x561fc40, 0x5613900),
    "words4": (0x64aa6d8, 0x56202f0, 0x56139b0),
    "words10": (0x64aa700, 0x5620080, 0x5613a00),
    "words3": (0x64aa728, 0x561fbe0, 0x5613960),
}
external = {"unwrap_failed": (0x64df830, 0x1680c10),
            "panic_poisoned": (0x64dffd0, 0x5c9d1a0)}
rust = ["rustc", "+1.95.0"]


def output(*args):
    return subprocess.check_output(args, text=True).strip()


root = Path(output(*rust, "--print", "sysroot"))
lld = root / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
commit = output(*rust, "-vV").split("commit-hash: ")[1].splitlines()[0]
print(output(*rust, "-V"), output(lld, "-flavor", "gnu", "--version"))
print("python", sys.version.split()[0], "capstone", cs.__version__, "elftools", elftools.__version__)
subprocess.run([*rust, "--crate-type=lib", "--emit=obj", "-O", "-Cpanic=abort",
                "--remap-path-prefix", f"{root}/lib/rustlib/src/rust=/rustc/{commit}",
                packet / "family.rs", "-o", work / "family.o"], check=True)
obj = ELFFile(open(work / "family.o", "rb"))


def refs(section):
    rel = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


# Follow input relocations instead of relying on anonymous section numbering.
layout = {path: ".rodata.str1.1"}
for reader, (address, shim, borrow) in tables.items():
    table, loc, once = refs(".text." + reader)
    assert table[1:3] == loc[1:3] == (2, -4)
    assert "4Once4call" in once[3]
    layout[address] = table[3]
    assert layout.setdefault(callsite, loc[3]) == loc[3]
    a, b = refs(table[3])
    assert a[:3] == (24, 1, 0) and b[:3] == (32, 1, 0)
    assert "vtable.shim" in a[3] and "call_once_force" in b[3]
    for va, method in [(shim, a[3]), (borrow, b[3])]:
        layout[va] = method
        panic, unwrap, poison = refs(method)
        assert panic[1:3] == (2, -4)
        assert layout.setdefault(empty, panic[3]) == panic[3]
        assert unwrap[1:3] == poison[1:3] == (9, -4)
        assert "unwrap_failed" in unwrap[3] and "panic_poisoned" in poison[3]

script = work / "place.ld"
script.write_text("SECTIONS {\n" + "".join(
    f' .s{va:x} 0x{va:x} : {{ *("{name}") }}\n' for va, name in sorted(layout.items()))
    + " .text 0x6700000 : { *(.text*) }\n .got : { *(.got) }\n"
      " /DISCARD/ : { *(.eh_frame*) }\n}\n", encoding="utf-8")
subprocess.run([lld, "-flavor", "gnu", "-shared", "-T", script, work / "family.o",
                "-o", work / "family.so"], check=True)
linked = ELFFile(open(work / "family.so", "rb"))
node = ELFFile(open("artifacts/node/115/hl-node", "rb"))
node.stream.seek(0)
assert hashlib.file_digest(node.stream, "sha256").hexdigest() == digest
print("node115", digest)


def read(va, size):
    node.stream.seek(next(node.address_offsets(va, size)))
    data = node.stream.read(size)
    assert len(data) == size
    return data


def dynamic(elf):
    return {a: (t, v) for a, t, v in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data())}


target, built = dynamic(node), dynamic(linked)
symbols = linked.get_section_by_name(".dynsym")
got = {symbols.get_symbol(t >> 32).name: a for a, (t, _) in built.items()
       if t & 0xffffffff == 6}
fde = {}
with open("work/index/node-115-fde.tsv") as rows:
    next(rows)
    for row in rows:
        start, end = row.split()[:2]
        fde[int(start, 16)] = int(end, 16)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
for gate in (0x52562e0, 0x52563e0):
    code = read(gate, fde[gate] - gate)
    hits = [(i.address, i.address + i.size + i.disp)
            for i in decoder.disasm(code, gate)
            if any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                   for o in i.operands)]
    for dest in (base, callsite, 0x64df9f0):
        site, = [s for s, d in hits if d == dest]
        print("xref", hex(site), hex(dest))
assert target[0x64df9f0] == (8, 0x5c87d50)

blob = bytearray()
records, candidates = [], []
pointers = {}
for va, name in sorted(layout.items()):
    section = linked.get_section_by_name(f".s{va:x}")
    assert section["sh_addr"] == va
    data = bytearray(section.data())
    if va == path:
        print("path", data)
        assert len(data) == 77 and data[-1] == 0
        assert data[:-1] == read(va, 76)
        continue
    assert len(data) == obj.get_section_by_name(name)["sh_size"]
    if va < base:
        assert fde[va] == va + len(data)
        raw = read(va, len(data))
        # The miniature DSO has a dense GOT. Rebase only its two external slots.
        print("unplaced GOT", hex(va), data.hex())
        before = sum(x == y for x, y in zip(data, raw))
        for offset, kind, add, symbol in refs(name):
            if kind == 2:
                assert va + offset + 4 + struct.unpack_from("<i", data, offset)[0] == empty
                continue
            slot, callee = next(v for k, v in external.items() if k in symbol)
            assert target[slot] == (8, callee) and callee in fde
            assert va + offset + 4 + struct.unpack_from("<i", data, offset)[0] == got[symbol]
            struct.pack_into("<i", data, offset, slot + add - va - offset)
        print("method", hex(va), before, "->", len(data), data.hex())
        assert data == raw
        continue
    assert va == base + len(blob)
    size = 24 if va in (callsite, empty) else 40
    assert len(data) == size and data == read(va, size)
    def edges(mapping):
        return {k-va: v for k, v in mapping.items() if va <= k < va+size}
    assert edges(built) == edges(target)
    assert sorted(edges(built)) == ([0] if size == 24 else [24, 32])
    rels = []
    for off, (kind, value) in sorted(edges(built).items()):
        assert kind == 8 and value in layout
        rels.append(dict(offset=off, width=8, kind=kind, addend=value))
    pointers[va] = edges(built)
    print("data", hex(va), data.hex(), [(o, hex(v)) for o, (_, v) in edges(built).items()])
    sha = hashlib.sha256(data).hexdigest()
    index = len(records)
    records.append(dict(address=va, relocations=rels))
    label = next((k for k, v in tables.items() if va == v[0]), "once.rs Location")
    candidates.append(dict(id=f"node115-once-family-{va:x}", target="node115",
        component="foundation", dependency="rust-std", label=f"LazyLock {label} {va:#x}",
        section=".data.rel.ro", address=va, size=size, target_body_sha256=sha,
        source=dict(path=str(packet/"linked.bin"), encoding="binary", offset=len(blob),
                    length=size, body_sha256=sha),
        source_kind="Rust 1.95.0 std LazyLock probe linked by rust-lld",
        boundary_basis="Whole input section with all R_X86_64_64 edges linked as RELATIVE",
        evidence=str(packet/"records.json"),
        relocations=dict(path=str(packet/"records.json"), pointer=["records", index, "relocations"])))
    blob.extend(data)
assert len(blob) == 208
for va, _, _ in tables.values():
    for wrong, _, _ in tables.values():
        if va != wrong:
            assert read(va, 40) == read(wrong, 40)
            assert pointers[va] != pointers[wrong]
    swapped = {24: pointers[va][32], 32: pointers[va][24]}
    assert swapped != {off: target[va+off] for off in (24, 32)}
    assert {24: pointers[va][24]} != pointers[va]
    damaged = bytearray(blob[va-base:va-base+40])
    damaged[8] ^= 1
    assert damaged != read(va, 40)
for loc in (callsite, empty):
    assert {0: (8, path+1)} != pointers[loc]
assert read(callsite, 24) != read(empty, 24)
print("controls 12 wrong tables raw equal, edges differ; 4 slot swaps differ; 4 missing edges, 4 size flips, 2 shifted paths, wrong Location rejected")
for file, content in [("linked.bin", blob), ("records.json", {"records": records}),
                      ("candidates.json", {"schema_version": 1, "windows": [], "data_windows": candidates})]:
    payload = content if file.endswith(".bin") else (json.dumps(content, indent=2)+"\n").encode()
    if sys.argv[1:] == ["--save"]:
        (packet/file).write_bytes(payload)
    else:
        assert (packet/file).read_bytes() == payload
