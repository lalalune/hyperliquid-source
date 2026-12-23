"""Static #115 Builder::new_read placement. Run from repository root."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
W = P.parent / 'RE-002-node115-thinlto-wave2-census'
L = P.parent / 'RE-002-node115-thinlto-external-slots-link'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
wave = json.loads((W / 'census.json').read_text())['records']
linked = {r['index']: r for r in json.loads((L / 'linked-comparison.json').read_text())['records']
          if r['wave'] == 'wave2'}
bindings = {(k, s): v for k, s, v in json.loads((L / 'bindings.json').read_text())['bindings']}
sha = lambda b: hashlib.sha256(b).hexdigest()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def extract(deps):
    def section(obj, name):
        body = obj.get_section_by_name(name).data()
        rel = obj.get_section_by_name('.rela' + name)
        fields = []
        if rel:
            for t in rel.iter_relocations():
                sym = obj.get_section(rel['sh_link']).get_symbol(t['r_info_sym'])
                label = sym.name or obj.get_section(sym['st_shndx']).name
                fields.append([t['r_offset'], t['r_info_type'], t['r_addend'], label])
        return dict(hex=body.hex(), rela=fields)

    out = {}
    for i in [241, 227, 226]:
        r = wave[i]
        obj = ELFFile(open(deps / r['cgu'], 'rb'))
        out[str(i)] = section(obj, '.text.' + r['symbol'])
    out['lsda'] = section(obj, '.gcc_except_table.' + wave[226]['symbol'])
    fields = {o: s for o, k, a, s in out['226']['rela']}
    out['drop'] = section(obj, '.text.' + fields[387])
    for f in deps.glob('thinlto_w2a-*.tokio_util-*.rcgu.o.rcgu.o'):
        unit = ELFFile(f.open('rb'))
        table = unit.get_section_by_name('.symtab')
        syms = table.get_symbol_by_name(fields[345])
        if not syms or syms[0]['st_shndx'] == 'SHN_UNDEF':
            continue
        data = unit.get_section(syms[0]['st_shndx'])
        loc = section(unit, data.name)
        (off, kind, add, path), = loc['rela']
        sym, = table.get_symbol_by_name(path)
        pos = sym['st_value']
        filename = unit.get_section(sym['st_shndx']).data()[pos:pos+sym['st_size']]
        require((off, kind, add) == (0, 1, 0) and len(filename) ==
                struct.unpack_from('<Q', bytes.fromhex(loc['hex']), 8)[0]+1, 'file relocation')
        loc['suffix'] = filename.split(b'/tokio-util-0.7.11/')[1].rstrip(b'\0').decode()
        out['location'] = loc
        return out
    raise ValueError('missing tokio-util location')


def check_body(code, fields, target):
    mask = set()
    for o, k, a, s in fields:
        require(k in (2, 4, 9) and a == -4 and code[o:o+4] == bytes(4), 'RELA field')
        mask.update(range(o, o+4))
    require(len(code) == len(target) and all(x == y or i in mask
            for i, (x, y) in enumerate(zip(code, target))), 'non-relocation bytes')


def frame(va, n, fde):
    start, size, aug, delta = struct.unpack_from('<iIBi', elf, fde+8)
    require((fde+8+start, size, aug) == (va, n, 4), 'FDE')
    return fde+17+delta


def instructions(va, n):
    code = elf[va-4096:va-4096+n]
    ins = {x.address: x for x in md.disasm(code, va)}
    require(sum(x.size for x in ins.values()) == n, 'decode')
    for x in ins.values():
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.CS_OP_IMM:
            require(x.operands[0].imm in ins, 'CFG destination')
    return ins


def call(ins, field):
    x = ins[field-1]
    require(x.mnemonic == 'call' and x.size == 5, 'direct call')
    return x.operands[0].imm


def location(record):
    suffix = record['suffix']
    path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio-util/' + suffix.encode()
    require(elf.count(path+b'\0') == 1, 'vendor path')
    filename = elf.index(path+b'\0')
    # RELATIVE addend selects the path, then match length and source coordinates.
    rel = image.get_section_by_name('.rela.dyn')
    hits = []
    for addr, info, add in struct.iter_unpack('<QQq', rel.data()):
        if info == 8 and add == filename:
            data = elf[addr-8192:addr-8192+24]
            if data == bytes(8)+struct.pack('<Q', len(path))+bytes.fromhex(record['hex'])[16:]:
                hits.append(addr)
    require(len(hits) == 1, 'location uniqueness')
    return hits[0]


def compare(fields, code, va, drop, loc, target):
    # Evaluate expressions from object RELA, never import a caller displacement.
    parts = []
    last = 0
    for o, k, a, name in fields:
        dest = drop if o in (387, 408) else loc if o == 345 else bindings[k, name]
        parts.extend((code[last:o], struct.pack('<i', dest+a-(va+o))))
        last = o+4
    result = b''.join(parts)+code[last:]
    require(result == target, 'linked bytes')
    return result


def reject(name, fn, reason):
    try:
        fn()
    except ValueError as err:
        require(str(err) == reason, 'wrong rejection')
        print('rejected', name, reason)
        return
    raise ValueError('accepted '+name)


if len(sys.argv) == 2:
    print(json.dumps(extract(Path(sys.argv[1])), indent=2))
    sys.exit()

proof = json.loads((P/'object.json').read_text())
elf = Path('artifacts/node/115/hl-node').read_bytes()
require(sha(elf) == SHA, 'node digest')
image = ELFFile(open('artifacts/node/115/hl-node', 'rb'))
print('node115', SHA)
raw = (W/'bodies.bin').read_bytes()
prior = (L/'linked-code.bin').read_bytes()
for i, fde in [(241, 0x10799d8), (227, 0x10752fc), (226, 0x1074d6c)]:
    r, l = wave[i], linked[i]
    va, n = r['start'], r['end']-r['start']
    lsda = frame(va, n, fde)
    target = elf[va-4096:va-4096+n]
    code = bytes.fromhex(proof[str(i)]['hex'])
    fields = proof[str(i)]['rela']
    require(code == raw[r['source_offset']:r['source_offset']+n] and
            sha(code) == r['source_body_sha256'], 'wave2 object')
    require([(o,k,a) for o,k,a,s in fields] ==
            [(t['offset'], t['kind'], t['addend']) for t in r['relocations']], 'geometry')
    check_body(code, fields, target)
    ins = instructions(va, n)
    old = prior[l['source_offset']:l['source_offset']+n]
    diff = [j for j in range(n) if old[j] != target[j]]
    require(sha(old) == l['source_body_sha256'] and n-l['after'] == len(diff), 'baseline')
    print(hex(va), 'size', n, 'original differences', sum(x!=y for x,y in zip(code,target)),
          'registered differences', diff)
    names = {o:s for o,k,a,s in fields}
    if i == 241:
        require(names[112] == wave[226]['symbol'] and
                call(ins, va+112) == wave[226]['start'], 'h2 ingress')
    elif i == 227:
        helper = call(ins, va+13)
        symbol = names[13]
        require('framed_write..FramedWrite' in symbol, 'peer drop')
        h = proof['drop']
        body = bytes.fromhex(h['hex'])
        frame(helper, len(body), 0x107533c)
        check_body(body, h['rela'], elf[helper-4096:helper-4096+len(body)])
        print('peer', hex(va+12), 'drop', hex(helper), len(body), 'bytes', len(h['rela']), 'RELA')

require(names[387] == names[408] == symbol and names[345].startswith('anon.'), 'shared symbol')
loc = location(proof['location'])
print('location', hex(loc), proof['location']['suffix'], struct.unpack_from('<II', elf, loc-8192+16))
table = bytes.fromhex(proof['lsda']['hex'])


def unwind(data):
    require(data == elf[lsda:lsda+len(data)], 'LSDA mismatch')


unwind(table)
require(not proof['lsda']['rela'] and len(table) == 48, 'LSDA geometry')
print('LSDA', hex(lsda), len(table), 'exact')
# Itanium ABI call-site table, ULEB128 offsets relative to this FDE.
require(table[:2] == b'\xff\x9b' and table[3] == 1, 'LSDA encoding')
stream = iter(table[5:5+table[4]])


def uleb(first):
    value, shift = first & 127, 0
    while first & 128:
        first = next(stream)
        shift += 7
        value |= (first & 127) << shift
    return value


cleanup = []
for first in stream:
    begin = uleb(first)
    length, pad, action = [uleb(next(stream)) for _ in range(3)]
    require(va+begin in ins and va+begin+length in (*ins, va+n), 'call-site range')
    if pad:
        require(va+pad in ins, 'landing pad')
        if action == 0:
            pc = va+pad
            while ins[pc].mnemonic in ('mov', 'lea'):
                pc += ins[pc].size
            require(call(ins, pc+1) == helper, 'cleanup edge')
            cleanup.append(pc+1-va)
            print('cleanup', hex(va+begin), hex(va+begin+length), 'pad', hex(va+pad),
                  'call', hex(pc))
require(sorted(cleanup) == [387, 408], 'both cleanup sites')
result = compare(fields, code, va, helper, loc, target)
print('new_read', len(result), 'exact', sha(result))
other = P.parent/'RE-001-node115-wave20-unattributed-a-census'/'windows.json'
hits = json.loads(other.read_text())['records'][549]['hits']
alternate, = set(hits)-{helper}
check_body(body, h['rela'], elf[alternate-4096:alternate-4096+len(body)])
reject('alternate drop '+hex(alternate), lambda: compare(fields, code, va, alternate, loc, target),
       'linked bytes')
reject('changed column', lambda: location(dict(proof['location'],
       hex=proof['location']['hex'][:-8]+'32000000')), 'location uniqueness')
reject('changed landing pad', lambda: unwind(table[:13]+bytes([table[13]^1])+table[14:]),
       'LSDA mismatch')
