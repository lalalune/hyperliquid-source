"""Run at repository root after build.sh. Read-only, static ELF comparison."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records, uleb

P = Path(__file__).resolve().parent
OLD = P.parent / 'RE-005-node115-domain-separator'
A, B = 0x169bf30, 0x169c18a
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(seq):
    x, = seq
    return x


def reject(label, check):
    try:
        check()
    except (AssertionError, ValueError):
        print('rejected', label)
        return
    raise RuntimeError(label)


def fresh():
    path = one(Path('work/b5-proof').glob('real.libreal.*rcgu.o'))
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    syms = obj.get_section_by_name('.symtab')
    fn = one(s for s in syms.iter_symbols() if 'collect_remaining' in s.name)
    text = obj.get_section(fn['st_shndx'])
    assert fn['st_value'] == 0 and fn['st_size'] == len(text.data())
    print('fresh', len(text.data()), text.data().hex())
    for r in obj.get_section_by_name('.rela' + text.name).iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        print('fresh RELA', r['r_offset'], r['r_info_type'], name, r['r_addend'])
        if name.startswith('.rodata.'):
            literal = obj.get_section(s['st_shndx']).data()
        if name.startswith('.data.rel.ro.'):
            loc = obj.get_section(s['st_shndx']).data()
            ref = one(obj.get_section_by_name('.rela' + name).iter_relocations())
            assert (ref['r_info_type'], ref['r_offset'], ref['r_addend']) == (1, 0, 0)
            path_sym = syms.get_symbol(ref['r_info_sym'])
            path = obj.get_section(path_sym['st_shndx']).data()[:struct.unpack_from('<Q', loc, 8)[0]]
    assert literal == b'capacity overflow' and struct.unpack('<QQII', loc) == (0, 94, 57, 18)
    assert path.endswith(b'alloc/src/vec/spec_from_iter_nested.rs')
    print('fresh Location R_X86_64_64 +0', path.decode(), '57:18')
    return literal, loc, path


assert __debug__, 'requires assertions'
print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(), 'capstone', cs.__version__)
literal, loc, path = fresh()
blob = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(blob) == PIN
print('node115', PIN)
frames = {f['start']: f for f in eh_frame_records(blob)[1]}
assert frames[A]['end'] == B
elf = ELFFile(io.BytesIO(blob))
text = elf.get_section_by_name('.text')
off = A - text['sh_addr'] + text['sh_offset']
target = blob[off:off+B-A]
hidden = bytearray(blob)
hidden[off:off+B-A] = bytes(B-A)
elf = ELFFile(io.BytesIO(hidden))
del hidden, blob
sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']


def get(a, size):
    s = one(s for s in sections if s['sh_addr'] <= a and a+size <= s['sh_addr']+s['sh_size'])
    elf.stream.seek(s['sh_offset'] + a - s['sh_addr'])
    return elf.stream.read(size)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, raw=None):
    f = frames[a]
    if raw is None:
        raw = get(a, f['end']-a)
    ops = {i.address: i for i in md.disasm(raw, a)}
    assert sum(i.size for i in ops.values()) == f['end']-a
    for i in ops.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ops
    print('FDE', hex(a), hex(f['end']), hex(f['fde']), len(ops), 'insns')
    return ops


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def lea(ops, pc):
    i = ops[pc]
    assert i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP
    show(i)
    return pc+i.size+i.disp


def table(ops, pc, guard):
    n = ops[guard].operands[1].imm + 1
    assert ops[guard].mnemonic == 'cmp' and ops[guard+ops[guard].size].mnemonic == 'ja'
    base = lea(ops, pc)
    assert [ops[pc+k].mnemonic for k in (7,11,14)] == ['movsxd','add','jmp']
    entries = [base+d for d, in struct.iter_unpack('<i', get(base, 4*n))]
    assert all(e in ops for e in entries)
    print('switch', hex(base), *map(hex, entries))
    return base, base+4*n


def hits(data, word):
    pos = data.find(word)
    while pos >= 0:
        yield pos
        pos = data.find(word, pos+1)


def unique_between(candidates, lo, hi, size):
    return one(x for x in candidates if lo <= x and x+size <= hi)


# Anchors in other complete FDEs. No collector operands available here.
assert get(A, B-A) == bytes(B-A)
left = decode(0x169c590)
right = decode(0x169cbe0)
_, lo = table(left, 0x169c5a7, 0x169c59d)
hi, _ = table(right, 0x169cd20, 0x169cd16)
ro = elf.get_section_by_name('.rodata')
lits = [ro['sh_addr']+k for k in hits(ro.data(), literal)]
lit = unique_between(lits, lo, hi, len(literal))
assert lit == lo and hi == (lit+len(literal)+3) & ~3
assert not any(get(lit+len(literal), hi-lit-len(literal)))
path_va = ro['sh_addr'] + one(hits(ro.data(), path))
rela = elf.get_section_by_name('.rela.dyn')
relative = {v: d for v, kind, d in struct.iter_unpack('<QQq', rela.data()) if kind == 8}
locs = [v for v,d in relative.items() if d == path_va and get(v,24) == loc]
slices = lea(decode(0x169b7a0), 0x169b93f)
for i, name in enumerate((b'primitive', b'constructed')):
    addr = slices + 16*i
    assert get(relative[addr], len(name)) == name and get(addr+8,8) == struct.pack('<Q', len(name))
after = lea(right, 0x169cfe3)
assert get(relative[after], 72).endswith(b'.rs')
location = unique_between(locs, slices+32, after, len(loc))
assert location == slices+32 == after-24
assert len(lits) == 16 and len(locs) == 3
print('bracket prediction', len(lits), 'x', len(locs), '->', hex(lit), hex(location))
reject('absent literal', lambda: unique_between(set(lits)-{lit}, lo, hi, len(literal)))
reject('absent Location', lambda: unique_between(set(locs)-{location}, slices+32, after, 24))

# Recompute helper addresses from registered hashes and ELF imports.
helpers = {'_rjem_malloc':0x6355830, '_rjem_sdallocx':0x635de30,
           '12handle_error':0x141e264, '9panic_fmt':0x1680e80}
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
slots = {}
for name, a in helpers.items():
    end = frames[a]['end']
    digest = sha(get(a, end-a))
    w = next(w for w in windows if w['start']==a and w['end']==end and w['target_body_sha256']==digest)
    slots[name] = one(v for v,d in relative.items() if d == a)
    print('helper', w['id'], hex(a), hex(slots[name]), digest)
del windows


def imported(section, kind, name):
    sec = elf.get_section_by_name(section)
    syms = elf.get_section(sec['sh_link'])
    return one(v for v,info,_ in struct.iter_unpack('<QQq', sec.data())
               if info & 0xffffffff == kind and syms.get_symbol(info >> 32).name == name)


slots['memcpy'] = imported('.rela.dyn', 6, 'memcpy')
resume = imported('.rela.plt', 7, '_Unwind_Resume')
plt = elf.get_section_by_name('.plt')
stubs = [i for i in md.disasm(plt.data(), plt['sh_addr']) if i.mnemonic=='jmp'
         and i.operands[0].mem.base==cs.x86.X86_REG_RIP and i.address+i.size+i.disp==resume]
slots['_Unwind_Resume'] = one(stubs).address
row = one(r for r in json.loads((OLD/'records.json').read_text())['records'] if r['start']==A)
source = bytes.fromhex((OLD/'rebuilt.hex').read_text())[4110:4110+B-A]
assert sha(source) == '08a2a4c36153df259cdd7c2aab9f4be798b8a13f834584174a3391bb87104355'
print('retained', len(source), source.hex())
fields = {}
for r in row['relocations']:
    p, kind = r['offset'], r['kind']
    assert r['addend'] == -4 and source[p:p+4] == bytes(4)
    if kind == 2:
        dest = lit if r['section'].startswith('.rodata.') else location
    else:
        key = one(k for k in slots if k in r['symbol'])
        assert kind == (4 if key == '_Unwind_Resume' else 9)
        dest = slots[key]
    fields[p] = dest
    print('retained RELA', p, kind, r['symbol'] or r['section'], -4, hex(dest))
assert len(fields) == 10


def compare(raw, mapping):
    # Compare arithmetic predictions only. Never modify code.
    covered = set()
    for p,d in mapping.items():
        assert struct.unpack_from('<i', raw, p)[0] == d-4-(A+p)
        covered.update(range(p,p+4))
    assert len(covered)==40 and len(raw)==len(source)
    assert all(x==y for i,(x,y) in enumerate(zip(source,raw)) if i not in covered)


compare(target, fields)
print('raw equal', sum(x==y for x,y in zip(source,target)), 'of 602; predicted 602/602')
for p in (516,523):
    alternatives = lits if p==516 else locs
    reject('duplicate at field '+str(p), lambda: compare(target, {**fields,p:next(x for x in alternatives if x!=fields[p])}))
ops = decode(A, target)
caller = decode(0x169e350)
edge = caller[0x169e49d]
assert edge.mnemonic=='call' and edge.operands[0].imm==A
show(edge)
for i in ops.values():
    if i.mnemonic=='call' or i.address in (0x169c131,0x169c138) or i.address>=0x169c15b:
        show(i)


def call_sites(data, code):
    # Omitted LPStart, optional indirect PC-relative type table, ULEB call sites.
    assert data[0] == 255 and data[1] in (255, 0x9b)
    pos = 2
    if data[1] != 255:
        _, pos = uleb(data, pos, len(data))
    assert data[pos] == 1
    size, pos = uleb(data, pos+1, len(data))
    end = pos + size
    assert end <= len(data)
    start = min(code)
    last = frames[start]['end']
    result = {}
    while pos < end:
        offset, pos = uleb(data, pos, end)
        length, pos = uleb(data, pos, end)
        pad, pos = uleb(data, pos, end)
        action, pos = uleb(data, pos, end)
        lo = start+offset
        hi = lo+length
        assert lo in code and (hi in code or hi==last) and hi>lo
        assert not pad or start+pad in code
        for pc, i in code.items():
            if lo <= pc < hi and i.mnemonic=='call':
                assert pc not in result and pc+i.size <= hi
                result[pc] = (start+pad if pad else 0, action)
    return result


def ownership(writer, collector):
    before = call_sites(writer, caller)
    inside = call_sites(collector, ops)
    assert before[0x169e445] == (0x169e51d, 0)
    assert before[edge.address] == (0x169e580, 0)
    assert {pc for pc,pair in inside.items() if pair[0]} == {0x169bfb1,0x169c144}
    assert inside[0x169bfb1] == inside[0x169c144] == (0x169c15b, 0)
    for pc in [0x169e445, edge.address, 0x169bfb1, 0x169c144]:
        print('cleanup', hex(pc), '->', hex((before if pc in caller else inside)[pc][0]))


outer = get(frames[min(caller)]['lsda'], 72)
inner = get(frames[A]['lsda'], 28)
print('LSDA', outer.hex(), inner.hex())
ownership(outer, inner)
# Real malformed metadata: redirect the allocation-error landing pad one byte
# into the TEST instruction. Leave all captured executable bytes untouched.
bad = bytearray(inner)
bad[6] ^= 1
reject('mid-instruction LSDA pad', lambda: ownership(outer, bad))
reject('truncated caller LSDA', lambda: ownership(outer[:32], inner))
drop = decode(0x169dbf0)
for pc in (0x169e36c,0x169e371,0x169e43a,0x169e445,0x169e44a,0x169e44f,
           0x169e475,0x169e485,0x169e495,0x169e520,0x169e528,0x169e52a,
           0x169e52f,0x169e535,0x169e53b,0x169e580,0x169e583,0x169e588,0x169e590):
    show(caller[pc])
for pc in (0x169bf3e,0x169bf69):
    show(ops[pc])
for pc in (0x169dc34,0x169dc43,0x169dc5a):
    show(drop[pc])
assert caller[0x169e588].operands[0].imm == min(drop)
assert caller[0x169e590].operands[0].imm == slots['_Unwind_Resume']
for i in (caller[0x169e535], ops[0x169c179], drop[0x169dc5a]):
    assert i.address+i.size+i.disp == slots['_rjem_sdallocx']
print('PASS')
