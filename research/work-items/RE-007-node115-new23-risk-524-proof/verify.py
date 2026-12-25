"""Static RE-007 #3916 comparison. No modification of code or target operands."""
import hashlib
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile


def check(ok, why):
    if not ok:
        raise ValueError(why)


def word(data, pos):
    return struct.unpack_from('<i', data, pos)[0]


def relocations(obj, section):
    rela = obj.get_section_by_name('.rela' + section.name)
    if rela is None:
        return []
    syms = obj.get_section(rela['sh_link'])
    result = []
    for r in rela.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        result.append((r['r_offset'], r['r_info_type'], name, r['r_addend']))
    return sorted(result)


def decode(va, data):
    ins = {i.address: i for i in cs.disasm(data, va)}
    check(sum(i.size for i in ins.values()) == len(data), 'partial decode')
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.operands[0].type == CS_OP_IMM:
            check(i.operands[0].imm in ins, 'branch outside instruction map')
    return ins


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def frame(va):
    fv = index[va]
    off = fv - eh['sh_addr']
    data = frames[off:off+4+word(frames, off)]
    check(fv + 8 + word(data, 8) == va, 'initial PC')
    return fv, data


def read_function(va):
    size = word(frame(va)[1], 12)
    return text[va-base:va-base+size]


def locate(name, selected=None):
    obj, sec = symbols[name]
    code = sec.data()
    fields = relocations(obj, sec)
    spans, start = [], 0
    for off, kind, symbol, add in fields:
        check(kind in (2, 4, 9, 41, 42) and off >= start, 'unexpected relocation')
        spans.append((start, code[start:off]))
        start = off + 4
    spans.append((start, code[start:]))
    bias, anchor = max(spans, key=lambda s: len(s[1]))
    pos, hits = text.find(anchor), []
    while pos >= 0:
        a = pos - bias
        if a >= 0 and a+len(code) <= len(text) and all(
                text.startswith(chunk, a+j) for j, chunk in spans):
            hits.append(base+a)
        pos = text.find(anchor, pos+1)
    print(name, 'text candidates', len(hits), list(map(hex, hits[:3])), 'size', len(code))
    check(hits, 'missing')
    if selected is None:
        va, = hits
    else:
        check(selected in hits, 'peer mismatch')
        va = selected
    print('selected', hex(va))
    target = read_function(va)
    check(len(target) == len(code), 'FDE extent')
    print('object', code.hex())
    for row in fields:
        print('RELA', row[0], row[1], row[2].split('.llvm.')[0], row[3])
    print('raw differences', sum(a != b for a,b in zip(code,target)),
          'outside RELA equal', len(code)-4*len(fields))
    return va


cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
node = Path('artifacts/node/115/hl-node')
digest = hashlib.sha256(node.read_bytes()).hexdigest()
check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'digest')
print('node115', digest)
print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
release = Path('work/risk524/release')
tests = (release.parent/'test.log').read_text()
check('3 passed; 0 failed' in tests and 'test buffered_entry_string_boundaries ... ok' in tests, 'tests')
print(*sorted(line for line in tests.splitlines() if line.startswith('test ') and line.endswith(' ... ok')), sep='\n')
elf = ELFFile(node.open('rb'))
section = elf.get_section_by_name('.text')
text, base = section.data(), section['sh_addr']
eh = elf.get_section_by_name('.eh_frame')
frames = eh.data()
hdr = elf.get_section_by_name('.eh_frame_hdr')
h, hv = hdr.data(), hdr['sh_addr']
check(h[:4] == bytes.fromhex('011b033b'), 'frame header')
index = {hv+x: hv+y for x,y in struct.iter_unpack('<ii', h[12:12+8*word(h,8)])}
deps = release/'deps'
binary, = [p for p in deps.glob('risk_settled_rmp-????????????????')
           if p.samefile(release/'risk_settled_rmp')]
symbols = {}
for path in sorted(deps.glob(binary.name+'.risk_settled_rmp.*rcgu.o')):
    obj = ELFFile(path.open('rb'))
    for s in obj.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
            sec = obj.get_section(s['st_shndx'])
            if s['st_value'] == 0 and s['st_size'] == sec['sh_size']:
                symbols[s.name] = obj, sec

entry, = [n for n, (_,s) in symbols.items()
          if 'OutcomeEntry$GT$9serialize' in n and s['sh_size'] == 767]
obj, sec = symbols[entry]
fields = relocations(obj, sec)
check(len(fields) == 11, 'call count')
spec, string, reserve = dict.fromkeys(r[2] for r in fields)
peer = decode(0x413f570, read_function(0x413f570))[0x413f997]
show(peer)
check(peer.mnemonic == 'call', 'spec caller')
dest = {spec: locate(spec, peer.operands[0].imm), string: locate(string)}
writer = dest[string]
w_ins = decode(writer, read_function(writer))
calls = [w_ins[writer+off-1] for off, kind, name, add in relocations(*symbols[string])
         if (kind, name, add) == (4, reserve, -4)]
check(len(calls) == 6 and all(i.mnemonic == 'call' for i in calls), 'reserve references')
for i in calls:
    show(i)
rv, = {i.operands[0].imm for i in calls}
dest[reserve] = locate(reserve, rv)
caller = 0x415b170
site = decode(caller, read_function(caller))[0x415b597]
show(site)
check(site.mnemonic == 'call', 'incoming edge')
va = site.operands[0].imm
check(va == locate(entry, va), 'incoming placement')
body = read_function(va)
ins = decode(va, body)
print('target', body.hex(), 'instructions', len(ins))
for i in ins.values():
    if i.mnemonic == 'call' or i.mnemonic == 'bswap' or any(
            k in i.op_str for k in ('0xa8]', '0x98]', '0xa0]', ', 0xcb')):
        show(i)
for i in decode(dest[fields[1][2]], read_function(dest[fields[1][2]])).values():
    if i.mnemonic == 'cmp' and i.op_str.endswith((', 0x20', ', 0x100', ', 0x10000')):
        show(i)

# Compare scalar ELF equations directly. Do not rewrite machine code.
def verify(data, original, equations):
    check(len(data) == len(original), 'size')
    end = 0
    for off, expected in equations:
        check(data[end:off] == original[end:off], 'fixed bytes')
        check(word(data, off) == expected, 'field')
        end = off+4
    check(data[end:] == original[end:], 'tail')


def exercise(data, original, equations):
    verify(data, original, equations)
    for pos in range(len(data)):
        bad = bytearray(data)
        bad[pos] ^= 1
        try:
            verify(bad, original, equations)
        except ValueError:
            continue
        raise ValueError(f'accepted corruption at {pos}')
    print('equal including fields', len(data), 'single-bit corruptions rejected', len(data))


eq = []
for off, kind, name, add in fields:
    check((kind, add) == (4, -4) and ins[va+off-1].mnemonic == 'call', 'PLT32')
    eq.append((off, dest[name]+add-(va+off)))
print('S+A-P', eq)
exercise(body, sec.data(), eq)

# Independently place the unwind record immediately before the next writer's FDE.
unwind = obj.get_section_by_name('.eh_frame')
r, = [r for r in relocations(obj, unwind) if r[2] == sec.name]
print('frame RELA', *r)
check(r[1:] == (2, sec.name, 0), 'frame PC32')
u = unwind.data()
start = r[0]-8
size = 4+word(u, start)
source = u[start:start+size]
cie = start+4-word(source, 4)
common = u[cie:cie+4+word(u, cie)]
check(frames.startswith(common) and len(common) == 24, 'first CIE')
next_fde, neighbor = frame(0x3c03250)
predicted = next_fde-size
first = eh['sh_addr']
check(next_fde+4-word(neighbor, 4) == first, 'neighbor CIE')
actual, target = frame(va)
check(predicted == actual, 'frame position')
print('CIE', hex(first), common.hex(), 'neighbor', hex(next_fde))
print('FDE', hex(actual), 'object', source.hex(), 'target', target.hex())
print('raw differences', sum(a != b for a,b in zip(source,target)))
exercise(target, source, [(4, predicted+4-first), (8, va-(predicted+8))])
