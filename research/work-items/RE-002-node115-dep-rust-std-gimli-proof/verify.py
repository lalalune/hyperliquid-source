"""Run from repository root. Only compile the probe, never execute it."""
import io
import struct
import subprocess
import tempfile
import tomllib
from hashlib import sha256
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
rust = ["rustc", "+1.95.0"]
digest = lambda b: sha256(b).hexdigest()
run = subprocess.check_output
lib = Path(run(rust + ["--print", "target-libdir"], text=True).strip())
lock = (lib.parents[1] / "src/rust/library/Cargo.lock").read_bytes()
assert digest(lock) == "24ee3436f747470180e01a14bb9dea54eba96be15f65ab0407922a7132de84b4"
packages = tomllib.loads(lock.decode())["package"]
for src, dep in [('std', 'addr2line'), ('addr2line', 'gimli')]:
    assert any(p['name'] == src and dep in p['dependencies'] for p in packages)
pkg, = [p for p in packages if p['name'] == 'gimli']
assert pkg['version'] == '0.32.3'
print("library lock", digest(lock), "gimli", pkg['version'], pkg['checksum'])
node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(io.BytesIO(node))
version = run(rust + ["-V"], text=True).strip()
assert version.replace("rustc ", "rustc version ").encode() in elf.get_section_by_name(".comment").data()
print(digest(node), version)
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(a, n):
    seg, = [s for s in segments if s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']]
    i = a - seg['p_vaddr'] + seg['p_offset']
    return node[i:i+n]


def member(name, expected):
    archive, = lib.glob("lib" + name + "-*.rlib")
    obj, = [m for m in run(["ar", "t", archive], text=True).splitlines() if m.endswith("cgu.0.rcgu.o")]
    data = run(["ar", "p", archive, obj])
    assert digest(data) == expected
    print(obj, expected)
    return ELFFile(io.BytesIO(data))


g = member("gimli", "a123bd9701d09362ed6b4bd67604df0086a1baa143de56f03faa4512a66e837e")
std = member("std", "ed7c4fbd4b8f6874e87861bbd8c887d53a71384bad51eb78e2e0bc157ff9e87b")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    run(rust + ["-O", "-Clto=thin", "-Csave-temps", "-Ccodegen-units=1", packet/"probe.rs"], cwd=tmp)
    def thin(name):
        path, = Path(tmp).glob("probe." + name + "-*.o")
        return ELFFile(io.BytesIO(path.read_bytes()))
    probe, thin_std = thin("gimli"), thin("std")

relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_info_type'] == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def reloc(obj, section):
    sym = obj.get_section_by_name('.symtab')
    for r in obj.get_section_by_name('.rela'+section).iter_relocations():
        s = sym.get_symbol(r['r_info_sym'])
        yield r['r_offset'], r['r_info_type'], s.name or obj.get_section(s['st_shndx']).name, r['r_addend']


def displacement(b, i):
    return struct.unpack_from('<i', b, i)[0]


def frame(addr, va):
    b = read(addr, 4+displacement(read(addr, 4), 0))
    assert addr+4-displacement(b, 4) == 0x103d604
    assert read(0x103d604+8, 17).hex() == '017a504c5200017810079b11244b051b1b'
    assert addr+8+displacement(b, 8) == va and b[16] == 4
    return b, displacement(b, 12), addr+17+displacement(b, 17)


def instructions(body, va):
    ins = {x.address-va:x for x in md.disasm(body, va)}
    assert sum(x.size for x in ins.values()) == len(body)
    for x in ins.values():
        if x.group(cs.CS_GRP_JUMP):
            assert x.operands[0].type == cs.CS_OP_IMM and x.operands[0].imm-va in ins
    return ins


def cleanup(table, ins, n):
    assert table[:3] == bytes.fromhex("ffff01")
    stream = io.BytesIO(table)
    stream.seek(4)
    def uleb():
        value = 0
        for shift in range(0, 64, 7):
            byte, = stream.read(1)
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("oversized ULEB")
    pads = []
    while stream.tell() < 4+table[3]:
        start, size, pad, action = (uleb() for _ in range(4))
        assert start in ins and (start+size in ins or start+size == n) and action == 0
        if pad:
            assert pad in ins
            call, = [i for i in ins if start <= i < start+size and ins[i].mnemonic == 'call']
            pads.append((call, pad))
    assert stream.tell() == 4+table[3] and len(pads) == 1
    return pads[0]


caller = 0x5c8bac0
_, length, _ = frame(0x13ccbd4, caller)
unit, = [s.name for s in std.iter_sections() if s.name.startswith('.text.') and
         'gimli4read5dwarf' in s.name and '4UnitI' in s.name and '3newC' in s.name]
stock = std.get_section_by_name(unit).data()
print("Unit::new sizes stock/thin/node", len(stock), thin_std.get_section_by_name(unit).data_size, length)
caller_body = read(caller, length)
calls = {x.address-caller+2 for x in md.disasm(caller_body, caller) if x.bytes[:2] == b'\xff\x15'}
eh = probe.get_section_by_name('.eh_frame').data()
refs = {name:i for i,t,name,a in reloc(probe, '.eh_frame') if t == 2 and a == 0}
for suffix, va, fde in [('Abbreviations6insert',0x1772602,0x1081004),
                        ('Abbreviation3new',0x17726fc,0x1081034),
                        ('Attributes4push',0x177277e,0x1081060)]:
    section, = [s.name for s in probe.iter_sections() if s.name.startswith('.text.') and s.name.endswith(suffix)]
    off, = [i for i,t,name,a in reloc(std, unit) if name == section[6:] and t == 9 and a == -4]
    assert off in calls and stock[off-2:off] == caller_body[off-2:off]
    print("pre-call 14 bytes stock/node", stock[off-16:off-2].hex(), caller_body[off-16:off-2].hex())
    slot = caller+off+4+displacement(caller_body, off)
    assert relative[slot] == va
    record, n, lsda = frame(fde, va)
    source = probe.get_section_by_name(section).data()
    body = read(va, n)
    assert n == len(source)
    ins = instructions(body, va)
    masked = set()
    for i,t,name,a in reloc(probe, section):
        assert t in (2,4,9) and a == -4
        masked.update(range(i,i+4))
        if name == 'malloc':
            assert body[i-7:i] == bytes.fromhex('bf50000000ff15')
            alloc = va+i+4+displacement(body,i)
            assert relative[alloc] == 0x6355830
            assert 0x102d850 + displacement(read(0x102d850, 4), 0) == relative[alloc]
            print("probe malloc(80) node slot", hex(alloc), "internal", hex(relative[alloc]))
    diff = {j for j in range(n) if source[j] != body[j]}
    print(suffix, hex(va), "Unit+field", hex(off), "slot", hex(slot), "stock/thin/node",
          g.get_section_by_name(section).data_size, len(source), n, "body", digest(body))
    print("raw differences", sorted(diff), "masked bytes", len(masked), "outside", sorted(diff-masked))
    assert not diff-masked
    table_name = '.gcc_except_table.'+section[6:]
    start = refs[section]-8
    assert refs[table_name] == start+17
    obj = eh[start:start+4+displacement(eh,start)]
    assert obj[:4]+obj[12:17]+obj[21:] == record[:4]+record[12:17]+record[21:]
    table = probe.get_section_by_name(table_name).data()
    assert read(lsda, len(table)) == table
    call, pad = cleanup(table, ins, n)
    print("FDE", hex(fde), "CFI", record[21:].hex(), "LSDA", hex(lsda), table.hex(),
          "protected call", hex(va+call), "cleanup", hex(va+pad))
    if suffix == 'Abbreviation3new':
        bad = bytearray(table)
        bad[6] += 1
        try:
            cleanup(bad, ins, n)
        except AssertionError:
            print("rejected landing pad +0x5b inside instruction")
        else:
            raise ValueError("corrupt LSDA accepted")

# Resolve the constructor's two PC-relative assertion operands against stock data.
ctor = next(s.name for s in g.iter_sections() if s.name.startswith('.text.') and s.name.endswith('Abbreviation3new'))
values = {i:name for i,t,name,a in reloc(g, ctor) if t == 2 and a == -4}
zero, = g.get_section_by_name('.symtab').get_symbol_by_name(values[60])
idx = zero['st_value']
expected = g.get_section(zero['st_shndx']).data()[idx:idx+zero['st_size']]
base = 0x17726fc
rhs, loc, helper = [base+i+4+displacement(read(base+i,4),0) for i in (60,67,84)]
assert expected == bytes(8) == read(rhs,8)
location = g.get_section_by_name(values[67])
(offset, kind, path_section, addend), = reloc(g, location.name)
assert (offset, kind) == (0, 1)
size, line, col = struct.unpack('<QII', location.data()[8:])
assert read(loc+8,16) == location.data()[8:]
path = g.get_section_by_name(path_section).data()[addend:addend+size]
assert relative[loc] == 0x43182e and read(relative[loc],size) == path
print("assert RHS", hex(rhs), expected.hex(), "location", hex(loc), path.decode(), line, col,
      "helper slot", hex(helper), "destination", hex(relative[helper]))
