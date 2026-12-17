"""Offline #115 fork linkage replay. Run from repository root."""
import bisect
import csv
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import tempfile
import sys
from collections import defaultdict
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FEE, SEARCH, INSERT, RPC, FORCE, SHIM = (
    0x2355610, 0x35bdb30, 0x5bd51a0, 0x5bda990, 0x5bee150, 0x5bee3b0)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def one(values):
    value, = values
    return value


def load(path):
    return json.loads(path.read_text())


inventory = load(ITEMS / 'RE-002-node115-vendor-inventory/inventory.json')
prov = load(ITEMS / 'RE-002-build-provenance/provenance-115.json')
blob = Path('artifacts/node/115/hl-node').read_bytes()
check(digest(blob) == SHA == prov['sha256'] == inventory['target']['sha256'], 'target')
elf = ELFFile(io.BytesIO(blob))
section = elf.get_section_by_name
compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
stamp = compiler.replace('rustc ', 'rustc version ')
check(stamp.encode() in section('.comment').data() and
      any(f['value'] == stamp for f in prov['facts']), 'compiler')
print(SHA, compiler, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
ro = section('.rodata')
text = section('.text')
code = text.data()
base = text['sh_addr']
check(ro['sh_addr'] == ro['sh_offset'], 'rodata mapping')
relative = {}
imports = {}
for name in ['.rela.dyn', '.rela.plt']:
    for off, info, val in struct.iter_unpack('<QQq', section(name).data()):
        if info == 8:
            relative[off] = val
        elif info & 0xffffffff in (6, 7):
            imports[off] = section('.dynsym').get_symbol(info >> 32).name

locations = defaultdict(list)
for addr, ptr in relative.items():
    if not 0x63f3c20 <= addr < 0x64df248:
        continue
    if not ro['sh_addr'] <= ptr < ro['sh_addr'] + ro.data_size:
        continue
    size, line, col = struct.unpack_from('<QII', blob, addr - 0x2000 + 8)
    if 1 <= size <= 220 and blob[ptr:ptr+size].endswith(b'.rs'):
        locations[blob[ptr:ptr+size], line, col].append(addr)

with open('work/index/node-115-fde.tsv') as f:
    index = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')
             if r['section'] == '.text'}
starts = sorted(index)


def body(a):
    row = index[a]
    p = int(row['fde_va'], 16)
    cie, delta, length = struct.unpack_from('<IiI', blob, p+4)
    check(p+4-cie == int(row['cie_va'], 16) and p+8+delta == a and
          length == int(row['size']) and a+length == int(row['end_va'], 16), 'FDE')
    return code[a-base:a-base+length]


def family(slots):
    paths = {('z_forks/'+d['directory']+'/'+s).encode(): d['directory']
             for d in inventory['forks'] for s in d['source_files']}
    loc = {v: paths[k] for (k, _, _), vs in locations.items() if k in paths for v in vs}
    check(set(paths) == {k for k, _, _ in locations if k in paths}, 'path inventory')
    candidates = set()
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if base+i+7+struct.unpack_from('<i', code, i+3)[0] in loc:
            candidates.add(starts[bisect.bisect_right(starts, base+i)-1])
    counts = defaultdict(list)
    for a in sorted(candidates):
        data = body(a)
        hits = set()
        calls = set()
        end = a
        for i in md.disasm(data, a):
            end = i.address+i.size
            if i.mnemonic not in ('lea', 'call', 'jmp'):
                continue
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                    v = i.address+i.size+op.mem.disp
                    if i.mnemonic == 'lea' and v in loc:
                        hits.add(loc[v])
                    elif i.mnemonic != 'lea' and v in slots:
                        calls.add(v)
        check(end == a+len(data), 'partial family decode')
        for fork in hits:
            counts[fork].append(calls)
    print('fork FDEs malloc sdallocx both (direct RIP call/jmp)')
    for fork in sorted(counts):
        rows = counts[fork]
        print(fork, len(rows), *(sum(v in r for r in rows) for v in slots),
              sum(len(r) == 2 for r in rows))
    check(len(counts) == 8 and sum(map(len, counts.values())) == 382, 'fork groups')
    check(all(any(slots[1] in r for r in group) for group in counts.values()), 'shared slot')


def objects(work):
    for wave in (5, 6):
        packet = ITEMS / f'RE-002-i3929-zforks-byte-matches-wave{wave}'
        for src in sorted(packet.glob('*.rs')):
            print(src.name, digest(src.read_bytes()))
            shutil.copy(src, work)
    subprocess.run(['bash', HERE/'build.sh'], cwd=work, check=True)
    for prefix in ['p', 'ef']:
        for file in sorted(work.glob(f'{prefix}_bin.{prefix}.*.rcgu.o')):
            yield ELFFile(io.BytesIO(file.read_bytes()))


def sym(e, s, x):
    return e.get_section(s['sh_link']).get_symbol(x['r_info_sym'])


def clean(name):
    return name.split('.llvm.')[0]


def builds(objs):
    for w in [5, 6]:
        p = ITEMS / f'RE-002-i3929-zforks-byte-matches-wave{w}'
        archive = (p/'bodies.bin').read_bytes()
        registry = load(Path(f'research/byte-windows/zforks-wave{w}.json'))['windows']
        for row in load(p/'records.json')['records']:
            a = row['start']
            source = one(r['source'] for r in registry if r['start'] == a)
            e, s = one((e, s) for e in objs for s in e.iter_sections()
                       if clean(s.name) == '.rela.text.'+clean(row['symbol']))
            raw = e.get_section(s['sh_info']).data()
            start = source['offset']
            check(raw == archive[start:start+len(raw)] and digest(raw) == source['body_sha256']
                  and len(raw) == len(body(a)), 'compiler body')
            rel = list(s.iter_relocations())
            check([(x['r_offset'], x['r_info_type'], x['r_addend']) for x in rel] ==
                  [(x['offset'], x['kind'], x['addend']) for x in row['relocations']], 'RELA')
            yield a, (row, raw, [(x, sym(e, s, x), e) for x in rel])


def validate_table(table, methods, header):
    check(header == struct.pack('<QQQ', 0, 8, 8) and
          [table.get(0x64c0060+i) for i in (24, 32)] == methods, 'method order')


def vtable(objs, rows):
    names = {clean(rows[a][0]['symbol']): a for a in (FORCE, SHIM)}
    e, s = one((e, s) for e in objs for s in e.iter_sections()
               if s.name.startswith('.rela.data.rel.ro') and
               {clean(sym(e, s, x).name) for x in s.iter_relocations()} == set(names))
    rs = sorted(s.iter_relocations(), key=lambda x: x['r_offset'])
    check([(x['r_offset'], x['r_info_type'], x['r_addend']) for x in rs] ==
          [(24, 1, 0), (32, 1, 0)], 'vtable relocations')
    methods = [names[clean(sym(e, s, x).name)] for x in rs]
    header = e.get_section(s['sh_info']).data()[:24]
    check(header == blob[0x64be060:0x64be078], 'vtable header')
    validate_table(relative, methods, header)
    swapped = dict(relative)
    swapped[0x64c0078], swapped[0x64c0080] = methods[::-1]
    try:
        validate_table(swapped, methods, header)
    except ValueError:
        print('0x64c0060 shim/force', *map(hex, methods), 'swap rejected')
    else:
        raise ValueError('accepted swapped methods')


def fields(a, data):
    result = {}
    starts_here = set()
    branches = set()
    end = a
    for i in md.disasm(data, a):
        starts_here.add(i.address)
        end = i.address+i.size
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if a <= dest < a+len(data):
                branches.add(dest)
        if i.mnemonic == 'call' and i.imm_size == 4:
            result[i.address-a+i.imm_offset] = (4, i.operands[0].imm)
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                check(i.disp_size == 4, 'RIP width')
                result[i.address-a+i.disp_offset] = (2 if i.mnemonic == 'lea' else 9,
                                                      end+op.mem.disp)
    check(end == a+len(data) and branches <= starts_here, 'decode/branch boundary')
    return result


def unique_literal(data):
    i = ro.data().find(data)
    check(i >= 0 and ro.data().find(data, i+1) == -1, 'literal multiplicity')
    return ro['sh_addr']+i


def predict(a, row, x, y, e, anchors):
    name = clean(y.name)
    kind = x['r_info_type']
    if kind == 9 and name in ['memcmp', 'memcpy', 'memmove']:
        return one(k for k, v in imports.items() if v == name and k < 0x64ee158), name
    if kind == 4 and name == '_Unwind_Resume':
        plt = section('.plt')
        data = plt.data()
        return one(plt['sh_addr']+i for i in range(0, len(data), 16)
                   if data[i:i+2] == b'\xff\x25' and imports.get(
                       plt['sh_addr']+i+6+struct.unpack_from('<i', data, i+2)[0]) == name), name
    if kind == 9 and name in anchors:
        return anchors[name], 'fee-peer'
    if a == SHIM and x['r_offset'] in anchors:
        return anchors[x['r_offset']], 'force-peer'
    if kind == 2:
        if 'TRUSTED_SETUP_TAU_G2' in name:
            lit = one(s.data() for obj in objs for s in obj.iter_sections()
                      if s.name == '.rodata.'+y.name)
            check(len(lit) == 96, 'point length')
            return unique_literal(lit), 'point'
        s = e.get_section(y['st_shndx'])
        if s.name.startswith('.rodata..Lanon'):
            return unique_literal(s.data()), 'literal'
        if s.data_size == 24 and s.name.startswith('.data.rel.ro'):
            path, line, col = row['location'].rsplit(':', 2)
            if a in (FORCE, SHIM) and x['r_offset'] == 0xbb:
                return None, 'duplicate-once'
            return one(locations[(row['fork']+'/'+path).encode(), int(line), int(col)]), 'location'
    return None, 'open'


def compare(candidate, target, unresolved):
    check(all(x == y or i in unresolved for i, (x, y) in enumerate(zip(candidate, target)))
          and len(candidate) == len(target), 'outside residual mask')


def replay(rows):
    anchors = {}
    totals = [0]*5
    output = bytearray()
    for a in [FEE, SEARCH, INSERT, RPC, FORCE, SHIM]:
        row, raw, rel = rows[a]
        target = body(a)
        candidate = bytearray(raw)
        operands = fields(a, target)
        mask = set()
        placed = []
        log = []
        mask_note = []
        for x, y, e in rel:
            off = x['r_offset']
            kind, actual = operands[off]
            check(kind == x['r_info_type'] and x['r_addend'] == -4 and
                  raw[off:off+4] == bytes(4), 'operand')
            predicted, basis = predict(a, row, x, y, e, anchors)
            if predicted is None:
                mask_note.append(f'{off:x}')
                mask.update(range(off, off+4))
                if a == FEE and y.name in ('_rjem_malloc', '_rjem_sdallocx'):
                    anchors[y.name] = actual
                if a == FORCE:
                    anchors[off] = actual
            else:
                struct.pack_into('<i', candidate, off, predicted-a-off-4)
                placed.append(off)
            log.append(f'{off:x}={actual:x}/{basis}')
        compare(candidate, target, mask)
        for off in placed:
            broken = candidate.copy()
            broken[off] ^= 1
            try:
                compare(broken, target, mask)
            except ValueError:
                continue
            raise ValueError('accepted damaged field')
        before, after = [sum(x == y for x, y in zip(data, target)) for data in (raw, candidate)]
        counts = [len(raw), before, after, len(placed), len(rel)]
        totals = [x+y for x, y in zip(totals, counts)]
        print(hex(a), *counts, digest(candidate))
        print(' '.join(log))
        print('residual offsets', ','.join(mask_note) or '-', 'flip rejects', len(placed))
        output.extend(candidate)
        if a == FORCE:
            check(raw == rows[SHIM][1] and
                  [(x['r_offset'], x['r_info_type'], y.name, y['st_shndx']) for x, y, _ in rel] ==
                  [(x['r_offset'], x['r_info_type'], y.name, y['st_shndx'])
                   for x, y, _ in rows[SHIM][2]], 'peer references')
    print('total length before after placed fields', *totals)
    slots = [anchors[k] for k in ('_rjem_malloc', '_rjem_sdallocx')]
    for slot in slots:
        v = relative[slot]
        print('GOT', hex(slot), 'RELATIVE', hex(v), 'FDE', len(body(v)))
    family(slots)
    check(totals == [2946, 2755, 2854, 30, 58], 'placement regression')
    if sys.argv[1:] == ['--emit']:
        Path('work/forks-placed.bin').write_bytes(output)
    else:
        check(output == (HERE/'placed.bin').read_bytes(), 'stored candidate')


with tempfile.TemporaryDirectory(dir='work') as tmp:
    objs = list(objects(Path(tmp)))
    rows = dict(builds(objs))
    vtable(objs, rows)
    replay(rows)
