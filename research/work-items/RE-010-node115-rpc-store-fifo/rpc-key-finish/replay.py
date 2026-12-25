"""Compare the store ThinLTO chain using only static ELF records."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
p = Path(__file__).parent
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(p.parent / "rpc-key-allocation/replay.py"))
base = prior["base"]
print("RE-011 #3922", base["pin"], "prior allocation replay passed")
functions = {}
for path in sorted(Path("work/i3922/build/target/release/deps").glob("b-*.l-*.rcgu.o.rcgu.o")):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF":
            assert sym.name not in functions
            functions[sym.name] = obj, sym


def unique(fragment):
    name, = [n for n in functions if fragment in n]
    return name


def read(name):
    obj, sym = functions[name]
    sec = obj.get_section(sym["st_shndx"])
    raw = sec.data()
    assert sym["st_value"] == 0 and sym["st_size"] == len(raw)
    edges = base["relocated"](obj, sec)
    return raw, edges


def compare(name, va, bindings):
    raw, edges = read(name)
    print(name, raw.hex(), edges)
    assert len(edges) == len(bindings)
    expected = base["body"](va, len(raw))
    placed = bytearray(raw)
    for (offset, kind, symbol, addend), (label, addr) in zip(edges, bindings):
        assert (symbol, addend) == (label, -4)
        assert raw[offset:offset+4] == bytes(4)
        if label:
            opcode = b"\xff\x25" if label == "memcpy" else b"\xff\x15"
            assert kind == 9 and raw[offset-2:offset] == opcode
        else:
            assert kind == 4 and raw[offset-1] == 0xe8
        struct.pack_into("<i", placed, offset, addr + addend - va - offset)
    count = sum(a == b for a, b in zip(raw, expected))
    print(hex(va), "raw equal", count, "placed", placed.hex())
    assert placed == expected
    for offset, *_ in edges:
        wrong = placed.copy()
        wrong[offset] ^= 8
        assert wrong != expected
    print("all bindings individually perturbed and rejected", len(edges))
    return count


grows = set()
for caller in ("11transaction17", "5block17"):
    name = unique(caller)
    raw, edges = read(name)
    edge, = [r for r in edges if "4grow17" in r[2]]
    off, kind, grow, add = edge
    assert (kind, add) == (9, -4) and raw[off-2:off+4] == bytes.fromhex("ff1500000000")
    print(name, edge)
    grows.add(grow)
grow, = grows
one = read(grow)[1][0][2]
assert "8grow_one17" in one
finish = unique("11finish_grow17")
obj, sym = functions[one]
other, target = functions[finish]
assert obj is other
rels = obj.get_section_by_name(".rela" + obj.get_section(sym["st_shndx"]).name)
dest = obj.get_section(rels["sh_link"]).get_symbol(rels.get_relocation(0)["r_info_sym"])
assert dest["st_info"]["type"] == "STT_SECTION" and dest["st_value"] == 0
assert dest["st_shndx"] == target["st_shndx"]
print("direct section", dest["st_shndx"], finish)
total = 0
for start, slot in [(0x57fed30, 0x64e4fe8), (0x5800210, 0x64e5108)]:
    total += compare(grow, start, [(one, slot), ("memmove", 0x64df568), ("memcpy", 0x64df508)])
total += compare(one, 0x5962b60, [("", 0x5963650),
                                 ("_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x64df498)])
total += compare(finish, 0x5963650, [("_rjem_rallocx", 0x64df580), ("_rjem_realloc", 0x64df588),
                                    ("_rjem_mallocx", 0x64df590), ("_rjem_malloc", 0x64df480)])
print("raw", total, "placed 637/637")
