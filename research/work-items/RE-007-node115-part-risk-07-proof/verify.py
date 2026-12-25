"""Static #115 selector placement. Run from repository root with Python 3."""
import hashlib
import io
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")
P = Path(__file__).resolve().parent
S = 'research/work-items/RE-007-risk-tier-selector/range.rs'
M = 'src/node115-margin-flat-compose/Cargo.toml'
V = 0x3cd80d0
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = ELFFile(io.BytesIO(raw))
print('node115', sha(raw), 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
reg, = [r for r in json.loads(Path('research/byte-windows/fp-risk.json').read_text())['windows']
        if r['start'] == V]
print(reg['id'], reg['evidence'])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
text = elf.get_section_by_name('.text')
base = text['sh_addr']
code = text.data()


def read(a, n):
    off, = elf.address_offsets(a, n)
    return raw[off:off+n]


index = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    a, z, _, _, f, c, *_ = line.split('\t')
    index[int(a, 16)] = tuple(int(i, 16) for i in (z, f, c))


def body(a):
    z, f, c = index[a]
    length, back, delta, size = struct.unpack('<IIiI', read(f, 16))
    assert length >= 13 and f+4-back == c and f+8+delta == a and size == z-a
    cie = read(c, 25)
    assert cie[4:9] == bytes(4)+b'\x01'
    assert (cie[9:17] == b'zR\0\x01\x78\x10\x01\x1b' or
            (cie[9:14] == b'zPLR\0' and cie[24] == 0x1b))
    return read(a, size)


def decode(a):
    b = body(a)
    ins = list(md.disasm(b, a))
    assert sum(i.size for i in ins) == len(b)
    print('FDE', hex(a), hex(a+len(b)), 'insns', len(ins))
    return {i.address: i for i in ins}


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def run(cmd):
    print(' '.join(cmd).replace(tmp, "<work>").replace(sysroot, "<sysroot>"))
    return subprocess.check_output(cmd, text=True)


def build(tmp):
    global sysroot
    rust = ['rustc', '+1.95.0']
    version = run(rust+['-vV'])
    assert 'host: x86_64-unknown-linux-gnu' in version
    print(version.strip())
    cargo = ['cargo', '+1.95.0', 'test', '--locked', '--offline', '-j2',
             '--manifest-path', M, '--target-dir', tmp]
    tests = run(cargo + ['--', '--test-threads=1'])
    common = rust + ['--edition=2021', '-O', '-Coverflow-checks=yes', '--cfg', 'hinted']
    run(common+[S, '--test', '-o', tmp+'/tests'])
    tests += run([tmp+'/tests', '--test-threads=1'])
    for line in tests.splitlines():
        if line.startswith('test ') and line.endswith(' ... ok'):
            print(line)
    sysroot = run(rust+["--print", "sysroot"]).strip()
    commit = re.search(r"commit-hash: (\w+)", version)[1]
    common += ["--remap-path-prefix", sysroot+"/lib/rustlib/src/rust=/rustc/"+commit]
    run(common+['--crate-type=lib', '-Ccodegen-units=16',
                '-Cllvm-args=-simplifycfg-sink-common=false', '--emit=obj', S, '--out-dir', tmp])
    defs = {}
    for obj in sorted(Path(tmp).glob('*.o')):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        symbols = e.get_section_by_name('.symtab')
        for s in symbols.iter_symbols():
            if not s.name or not isinstance(s['st_shndx'], int) or not s['st_size']:
                continue
            section = e.get_section(s['st_shndx'])
            rel = e.get_section_by_name('.rela'+section.name)
            fields = []
            for r in rel.iter_relocations() if rel else []:
                t = symbols.get_symbol(r['r_info_sym'])
                name = t.name or e.get_section(t['st_shndx']).name
                fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
            if s['st_value'] == 0 and s['st_size'] == section['sh_size']:
                assert s.name not in defs or defs[s.name] == (section.data(), fields), s.name
                defs[s.name] = (section.data(), fields)
    return defs


sysroot = "<sysroot>"
with tempfile.TemporaryDirectory(dir='work') as tmp:
    defs = build(tmp)
root, = [k for k in defs if 'recovered_range' in k]
source, rels = defs[root]
assert sha(source) == reg['source']['body_sha256'] and len(source) == 450
assert all(r[2] == -4 for r in rels)
assert [t for _, t, _, _ in rels] == [4]*5+[2, 9]
print(root, source.hex())
print('RELA offset type addend symbol (1=64 2=PC32 4=PLT32 9=GOTPCREL)')
for r in rels:
    print(*r)


def positions(b):
    i = code.find(b)
    while i >= 0:
        yield base+i
        i = code.find(b, i+1)


def mask(b, fields):
    x = bytearray(b)
    for off, kind, add, _ in fields:
        assert kind in (2, 4, 9) and add in (-4, 12, 28, 44) and off+4 <= len(b)
        x[off:off+4] = bytes(4)
    return bytes(x)


# Search using compiler code only. Exclude the entire selector as a witness.
groups = {}
for _, _, _, name in rels[:5]:
    b, fields = defs[name]
    assert mask(b, fields) == b
    if "find_leaf_edges_spanning_range" in name:
        assert len(b) == 1429 and len(fields) == 18
    else:
        assert "partition_point" in name and len(b) in (226, 228) and not fields
    if b not in groups:
        print('helper', name, len(b), b.hex())
        for r in fields:
            print(*r)
        prefix = min([len(b)] + [r[0] for r in fields])
        hits = [a for a in positions(b[:prefix]) if a in index and
                (a+len(b) <= V or a >= V+450) and mask(body(a), fields) == b]
        print('matching FDEs', *map(hex, hits))
        groups[b] = hits
    else:
        print('same helper', name, sha(b))
assert {len(b): len(h) for b, h in groups.items()} == {1429: 1, 228: 1, 226: 3}
inclusive, = next(h for b, h in groups.items() if len(b) == 228)
twins = next(h for b, h in groups.items() if len(b) == 226)
# Two disjoint callers consume the other two twins. Layout is an inference.
others = set()
for a, site in [(0x2dd1b80, 0x2dd1c38), (0x4de5ad0, 0x4de5b8d)]:
    call = decode(a)[site]
    show(call)
    assert call.mnemonic == 'call' and call.bytes[0] == 0xe8
    others.add(call.operands[0].imm)
strict, = set(twins)-others
assert strict == min(twins, key=lambda x: abs(x-inclusive))
print('inferred strict', hex(strict), 'distance from inclusive', strict-inclusive)
dest = [strict if len(defs[n][0]) == 226 else groups[defs[n][0]][0] for *_, n in rels[:5]]

# Read the actual data relocation in the compiler Location.
loc, pointers = defs[rels[5][3]]
(pointer,) = pointers
assert pointer[:3] == (0, 1, 0)
path, empty = defs[pointer[3]]
path = path.removesuffix(b"\x00")
assert not empty and len(loc) == 24 and path.endswith(b'library/core/src/slice/index.rs')
assert struct.unpack('<QQII', loc) == (0, len(path), 1020, 51)
assert 'slice_index_fail' in rels[6][3]
print('Location', loc.hex(), *pointer, path.decode())
relative = {a: val for a, kind, val in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
            if kind == 8}
paths = {s["p_vaddr"]+m.start() for s in elf.iter_segments(type="PT_LOAD")
         for m in re.finditer(re.escape(path), s.data())}
locations = [a for a, val in relative.items() if val in paths and read(a, 24) == loc]
print('matching Locations', *map(hex, locations))
pairs = set()
for start, site in [(0x3be6f50, 0x3be71d1), (0x452c420, 0x452c4d5), (0x4534c70, 0x4534d11)]:
    peer = decode(start)
    lea, zero, call = (peer[site+x] for x in (0, 7, 9))
    for i in (lea, zero, call):
        show(i)
    assert lea.bytes[:3] == bytes.fromhex('488d0d') and zero.op_str == 'edi, edi'
    assert zero.mnemonic == 'xor' and call.bytes[:2] == bytes.fromhex('ff15')
    pairs.add((lea.address+lea.size+lea.disp, call.address+call.size+call.disp))
(location, slot), = pairs
assert location in locations and len(locations) > 1 and len(body(relative[slot])) == 200
print('peer Location', hex(location), 'path', hex(relative[location]), 'slot', hex(slot),
      'panic FDE', hex(relative[slot]), sha(body(relative[slot])))
dest.extend([location, slot])

# Only now inspect the selector and compare symbolic displacement predictions.
for a, site in [(0x38b5300, 0x38b532d), (0x38b54b0, 0x38b54dd)]:
    edge = decode(a)[site]
    show(edge)
    assert edge.bytes[0] == 0xe8 and edge.operands[0].imm == V
target = body(V)
assert sha(target) == reg['target_body_sha256']
ins = decode(V)
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in ins
        show(i)
print('selector target', target.hex())
assert source == mask(source, rels) == mask(target, rels)
raw_equal = sum(x == y for x, y in zip(source, target))
counts = [raw_equal]*2


def matches(sample, predicted):
    return mask(sample, rels) == source and all(
        struct.unpack_from('<i', sample, off)[0] == d+add-(V+off)
        for (off, _, add, _), d in zip(rels, predicted, strict=True))


for (off, kind, add, name), d in zip(rels, dest, strict=True):
    i, = [i for i in ins.values() if i.address+i.size == V+off+4]
    assert (i.imm_offset if kind == 4 else i.disp_offset) == V+off-i.address
    show(i)
    expected = struct.pack('<i', d+add-(V+off))
    gain = sum(x != 0 for x in expected)
    print('field', off, hex(d), expected.hex(), 'gain', gain)
    counts[0] += gain if d != strict else 0
    counts[1] += gain
assert matches(target, dest) and counts[1] == len(source)
print('raw / five peer+unique / seven incl inferred', raw_equal, *counts, 'of', len(source))
for k in range(len(target)):
    damaged = bytearray(target)
    damaged[k] ^= 1
    assert not matches(damaged, dest)
for other in others:
    assert not matches(target, [other if d == strict else d for d in dest])
for other in set(locations)-{location}:
    assert not matches(target, dest[:5]+[other, slot])
print('rejected low-bit corruptions', len(target), 'strict twins', len(others),
      'alternate Locations', len(locations)-1)
