"""Static ELF binding and exact full-body comparisons. Run from repository root."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_REG_RSI
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
digest = lambda x: hashlib.sha256(x).hexdigest()
node = Path('artifacts/node/115/hl-node').read_bytes()
if digest(node) != SHA or not __debug__:
    raise ValueError('require #115 and enabled assertions')
print('node115', SHA)
with open('work/index/node-115-fde.tsv') as stream:
    fde = {int(r['start_va'],16): r for r in csv.DictReader(stream, delimiter='\t')}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def body(a):
    record = fde[a]
    f = int(record['fde_va'],16)
    cie, pc, n = struct.unpack_from('<IiI', node, f+4)
    assert f+4-cie == int(record['cie_va'],16) == 0xca6ed8
    assert f+8+pc == a and a+n == int(record['end_va'],16)
    return node[a-4096:a-4096+n]


def rip(i):
    m = i.operands[-1].mem
    assert m.base == X86_REG_RIP
    return i.address+i.size+m.disp


# The independent nine-way sizing function has all seven shared u32 literals.
tags = {}
for i in md.disasm(body(0x581dc30), 0x581dc30):
    if i.mnemonic == 'lea' and i.operands[0].reg == X86_REG_RSI and i.operands[1].mem.base == X86_REG_RIP:
        dest = rip(i)
        n, = struct.unpack_from('<I',node,dest)
        if n < 7:
            assert tags.setdefault(n,dest) == dest
assert len(tags) == 7
print('tags', *(f'{k}={tags[k]:x}' for k in sorted(tags)))
loc, panic = [rip(i) for i in md.disasm(body(0x5822370),0x5822370)
              if i.mnemonic in ('lea','call')]
print('overflow location/GOT', hex(loc), hex(panic))
assert any(i.mnemonic == 'call' and i.op_str == '0x5aaa630'
           for i in md.disasm(body(0x58272e0),0x58272e0))
# Known helper entries, Count then Bytes. See README for attribution.
bindings = {
    '3tag17': (0x58220e0,0x5821f30), '4word17': (0x5822b90,0x5822910),
    '4tree17': (0x52014f0,0x5200490), '5queue17': (0x5826f50,0x58272e0),
    '5block17': (0x4fb64c0,0x4fb65f0), '6status17': (0x5aa9710,0x5aa9850),
    'do_reserve_and_handle': (None,0x5963a10),
}
entries = {'request': (0x5aaa740,0x5aaab70), 'response': (0x5aaac40,0x5aaa810),
           'status': bindings['6status17'], 'peer': (None,0x5aaa630)}
registry = {w['start']:w for w in json.loads(Path('research/byte-windows/fp-node-runtime.json').read_text())['windows']}


def jump_table(obj, sec, a, code):
    # Solve table base from the first entry, then require all seven offsets.
    rel = obj.get_section_by_name('.rela'+sec.name)
    offsets = []
    for x in rel.iter_relocations():
        sym = obj.get_section(rel['sh_link']).get_symbol(x['r_info_sym'])
        assert obj.get_section(sym['st_shndx']).name == code.name
        assert x['r_info_type'] == 2 and x['r_offset'] == 4*len(offsets)
        offsets.append(x['r_addend']-x['r_offset'])
    assert len(offsets) == 7
    valid = {i.address for i in md.disasm(code.data(),0)}
    assert set(offsets) <= valid
    matches = []
    for pos in range(0x430400,0xb9ea40-27,4):
        if struct.unpack_from('<i',node,pos)[0]+pos == a+offsets[0]:
            if struct.unpack_from('<7i',node,pos) == tuple(a+x-pos for x in offsets):
                matches.append(pos)
    base, = matches
    print('table',hex(base),'case offsets',*map(hex,offsets))
    return base


def rebuild(obj, code, name):
    rel = obj.get_section_by_name('.rela'+code.name)
    fields = [(r,obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym']))
              for r in rel.iter_relocations()]
    vec = any('Bytes' in s.name for _,s in fields)
    a = entries[name][vec]
    built = bytearray(code.data())
    log = []
    for r,s in fields:
        off = r['r_offset']
        typ = r['r_info_type']
        assert r['r_addend'] == -4 and built[off:off+4] == bytes(4)
        sec = obj.get_section(s['st_shndx']) if isinstance(s['st_shndx'],int) else None
        symbol = s.name or sec.name
        if typ == 4:
            key, = [k for k in bindings if k in symbol]
            dest = bindings[key][vec]
            assert dest in fde
        elif typ == 9 and 'panic_const_add_overflow' in symbol:
            dest = panic
        elif typ == 2 and sec.name.startswith('.data.rel.ro'):
            dest = loc
        elif typ == 2 and sec.name == '.rodata.cst4':
            dest = tags[struct.unpack_from('<I',sec.data(),s['st_value'])[0]]
        elif typ == 2 and sec.name.startswith('.rodata._ZN'):
            dest = jump_table(obj,sec,a,code)
        else:
            raise ValueError(symbol,typ)
        struct.pack_into('<i',built,off,dest-a-off-4)
        log.append((off,dest))
    return a, built, log


def exact(x,y):
    if x != y:
        raise ValueError('unequal body')


def compare(obj):
    rows, out = [], bytearray()
    total = old_total = controls = 0
    for sec in obj.iter_sections():
        if not sec.name.startswith('.text._ZN4wire'):
            continue
        for name in entries:
            if name+'17h' in sec.name:
                a, data, log = rebuild(obj,sec,name)
                break
        else:
            continue
        expected = body(a)
        exact(data,expected)
        prior = registry[a]
        assert prior['end'] == a+len(data) and prior['target_body_sha256'] == digest(expected)
        src = prior['source']
        previous = Path(src['path']).read_bytes()[src['offset']:src['offset']+len(data)]
        assert digest(previous) == src['body_sha256']
        equal = sum(x==y for x,y in zip(previous,expected))
        old_total += equal
        total += len(log)
        print(hex(a),fde[a]['fde_va'],name,'old',equal,'new',len(data),'of',len(data),digest(data))
        print(' '.join(f'+{off:x}->{dest:x}' for off,dest in log))
        for index in [0,*(off for off,_ in log)]:
            bad = data.copy()
            bad[index] ^= 1
            try:
                exact(bad,expected)
            except ValueError:
                controls += 1
            else:
                raise RuntimeError('mutation survived')
        row = {k:prior[k] for k in ('id','target','component','label','start','end','target_body_sha256','source_kind')}
        row.update(source=dict(path=str(P/'linked.bin'),encoding='binary',offset=len(out),
                               length=len(data),body_sha256=digest(data)),
                   evidence=str(P/'offline.log'),
                   boundary_basis=f"Complete #115 FDE {fde[a]['fde_va']}, rustc 1.95.0 wire.rs with {len(log)} placed ELF fields")
        rows.append(row)
        out.extend(data)
    assert len(set(r['start'] for r in rows)) == 7 and len(out) == 3003
    print('old',old_total,'new',len(out),'placed',total,'mutations rejected',controls)
    return {'linked.bin':out,'candidates.json':(json.dumps(dict(schema_version=1,windows=rows),indent=2)+'\n').encode()}


with tempfile.TemporaryDirectory(dir='work') as tmp:
    rust = ['rustc','+1.95.0','--edition=2021','-O','-Coverflow-checks=yes',
            '-Crelocation-model=pie','-Clto=off','-Ccodegen-units=1',P/'wire.rs']
    objpath = Path(tmp)/'wire.o'
    subprocess.run(rust+['--crate-type=rlib','--emit=obj','-o',objpath],check=True)
    with objpath.open('rb') as stream:
        files = compare(ELFFile(stream))
    subprocess.run(rust+['--test','-o',Path(tmp)/'tests'],check=True)
    subprocess.run([Path(tmp)/'tests','--test-threads=1'],check=True)
    for filename,data in files.items():
        if sys.argv[1:] == ['--record']:
            (P/filename).write_bytes(data)
        else:
            exact((P/filename).read_bytes(),data)
