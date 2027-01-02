"""Compare ordinary Rust frame records selected solely by exact code."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from subprocess import check_output
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records


def require(ok):
    if not ok:
        raise ValueError('unexpected input or comparison')


def digest(data):
    return sha256(data).hexdigest()


def word(data, i):
    require(0 <= i <= len(data)-4)
    return int.from_bytes(data[i:i+4], 'little')


def record(data, i):
    end = i+4+word(data, i)
    require(i+16 <= end <= len(data))
    return data[i:end]


def delta(n):
    return n.to_bytes(4, 'little', signed=True)


def compare(actual, expected, offsets):
    require(actual == expected)
    for k in offsets:
        corrupt = bytearray(actual)
        corrupt[k] ^= 1
        require(corrupt != expected)


node = Path('artifacts/node/115/hl-node').read_bytes()
require(digest(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
print('RE-002 #11390 Linux x86-64 #115', digest(node))
print(check_output(['rustc', '-Vv']).decode().strip())
elf = ELFFile(BytesIO(node))
text = elf.get_section_by_name('.text')
bias = text['sh_addr']-text['sh_offset']
eh = elf.get_section_by_name('.eh_frame')
require(eh['sh_addr'] == eh['sh_offset'])
_, frames = eh_frame_records(node)
by_code = defaultdict(list)
for f in frames:
    if text['sh_addr'] <= f['start'] < f['end'] <= text['sh_addr']+text['sh_size']:
        by_code[digest(node[f['start']-bias:f['end']-bias])].append(f)

lib = Path(check_output(['rustc','--print','target-libdir']).decode().strip())
sources = defaultdict(list)
stats = Counter()
for crate in ('core', 'alloc', 'std'):
    archive, = sorted(lib.glob('lib'+crate+'-*.rlib'))
    obj, = [x for x in check_output(['ar','t',archive]).decode().splitlines() if x.endswith('.o')]
    data = check_output(['ar','p',archive,obj])
    print(crate, archive.name, digest(archive.read_bytes()), obj, digest(data))
    src = ELFFile(BytesIO(data))
    sections = list(src.iter_sections())
    rel = {s['sh_info'] for s in sections if s['sh_type'] == 'SHT_RELA'}
    syms = src.get_section_by_name('.symtab')
    buf = src.get_section_by_name('.eh_frame').data()
    refs = {r['r_offset']: r for r in src.get_section_by_name('.rela.eh_frame').iter_relocations()}
    i = 0
    while i < len(buf):
        s = record(buf, i)
        pos = i
        i += len(s)
        if not word(s, 4) or s[16] != 0:
            continue
        stats['ordinary'] += 1
        r = refs[pos+8]
        sym = syms.get_symbol(r['r_info_sym'])
        idx = sym['st_shndx']
        require(r['r_info_type'] == 2 and sym['st_value'] == r['r_addend'] == 0)
        require(s[8:12] == bytes(4) and sections[idx].name.startswith('.text'))
        code = sections[idx].data()
        require(len(code) == word(s, 12))
        if idx in rel:
            stats['relocated'] += 1
            continue
        cie = record(buf, pos+4-word(s, 4))
        sources[digest(code)].append((crate, pos, sections[idx].name, code, cie, s))

bindings = []
seen = set()
for key, candidates in sources.items():
    matches = by_code[key]
    if len(candidates) != 1 or len(matches) != 1:
        stats['no_target' if not matches else 'ambiguous'] += len(candidates)
        print('SKIP', key, len(candidates), [hex(x['start']) for x in matches])
        continue
    (crate, pos, name, code, cie, s), = candidates
    f, = matches
    a, b, pc = f['fde'], f['cie'], f['start']
    require(not f['lsda'] and cie[4:17] == bytes(4)+b'\x01zR\0\x01\x78\x10\x01\x1b')
    compare(node[pc-bias:f['end']-bias], code, [0, len(code)-1])
    compare(record(node,b), cie, [9, 16])
    if b not in seen:
        print('CIE', hex(b), cie.hex())
        seen.add(b)
    t = record(node,a)
    predicted = s[:4]+delta(a+4-b)+delta(pc-a-8)+s[12:]
    if predicted != t:
        print('DIFF', crate, hex(pos), hex(pc), hex(a), s.hex(), t.hex())
        stats['diff'] += 1
        continue
    compare(t, predicted, [0,4,8,12,16,17])
    raw = sum(x == y for x,y in zip(s,t))
    print('MATCH', crate, hex(pos), hex(pc), hex(f['end']), key, code[:8].hex(),
          code[-8:].hex(), hex(a), hex(b), s.hex(), t.hex(), raw, name)
    bindings.append(f)
    stats[crate] += 1
    stats['raw'] += raw
    stats['bytes'] += len(t)
    stats['code'] += len(code)
require(len(bindings) == 21 and stats['bytes'] == 812 and stats['raw'] == 670)
require(stats['ordinary'] == stats['relocated']+stats['no_target']+stats['ambiguous']+len(bindings))
print(dict(stats))
print('PASS 21 exact bodies, 21 reconstructed FDEs, first/last code and six frame mutations per binding rejected')
