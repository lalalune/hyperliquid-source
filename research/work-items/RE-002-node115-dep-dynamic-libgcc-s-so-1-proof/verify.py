"""Static Rust sysroot placement and cleanup proof for node 115."""
import io
import json
import platform
import re
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
BASE = 0x5c806c0
NAME = '_RNCNCNvNtNtCsjrHSEGnQ3l9_3std3sys9backtrace10__print_fmts_00B9_'


def run(*args):
    return subprocess.check_output(args)


def digest(data):
    return sha256(data).hexdigest()


def one(items):
    value, = items
    return value


def signed(b, i):
    return struct.unpack_from('<i', b, i)[0]


def archive(kind, pin):
    path = one(sorted(lib.glob('lib' + kind + '-*.rlib')))
    assert digest(path.read_bytes()) == pin
    member = one(x for x in run('ar', 't', path).decode().splitlines() if x.endswith('.o'))
    print(path.name, pin, member)
    return ELFFile(io.BytesIO(run('ar', 'p', path, member)))


print(platform.python_version(), elftools.__version__, capstone.__version__,
      run('ar', '--version').splitlines()[0].decode())
print(run('rustc', '+1.95.0', '-Vv').decode().strip())
lib = Path(run('rustc', '+1.95.0', '--print', 'target-libdir').decode().strip())
std = archive('std', '2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95')
core = archive('core', 'ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2')
node = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node', digest(node))
elf = ELFFile(io.BytesIO(node))
section = elf.get_section_by_name
text = section('.text').data()
start = section('.text')['sh_addr']
ro = section('.rodata')
data = ro.data()
body = std.get_section_by_name('.text.' + NAME)
raw = body.data()
# Exclude the whole caller from helper searches.
text = text[:BASE-start] + bytes(len(raw)) + text[BASE-start+len(raw):]


def relocations(obj, sec):
    tab = obj.get_section_by_name('.rela' + sec.name)
    if tab:
        symbols = obj.get_section(tab['sh_link'])
        for r in tab.iter_relocations():
            assert r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4
            sym = symbols.get_symbol(r['r_info_sym'])
            yield r['r_offset'], r['r_info_type'], sym


def code(obj, sec, adjacent=None):
    # Search for the longest fixed fragment, then check every fixed byte.
    b = sec.data()
    fields = [i for i, _, _ in relocations(obj, sec)]
    spans = list(zip([0] + [i+4 for i in fields], fields + [len(b)]))
    lo, hi = max(spans, key=lambda s: s[1]-s[0])
    hits = [start+m.start()-lo for m in re.finditer(re.escape(b[lo:hi]), text)
            if all(text[m.start()-lo+i:m.start()-lo+j] == b[i:j] for i, j in spans)]
    print('peer', sec.name, len(b), 'mask4', fields, 'hits', len(hits), [hex(h) for h in hits[:4]])
    if adjacent is not None:
        print(hex(adjacent), b.hex(), text[adjacent-start:adjacent-start+len(b)].hex())
        assert adjacent not in hits
        return adjacent
    if hits:
        return one(hits)
    # Disjoint linked helper records for ThinLTO variants.
    if 'is_contained_in' in sec.name:
        return registered('thinlto-external-slots-link', 0x5cac060, sec.name)
    if 'Symbol4name' in sec.name:
        return registered('thin-sysroot-neighbor-link', 0x5c907d0, sec.name)
    assert 'print_raw_with_column' in sec.name
    return registered('std-vtable-link', 0x5c903d0, sec.name)


def registered(packet, va, name):
    path = Path('research/work-items/RE-002-node115-' + packet)
    j = json.loads((path/'linked-comparison.json').read_bytes())
    assert j['target_sha256'] == digest(node)
    row = one(r for r in j['records'] if r['id'].endswith(f'-{va:x}'))
    if 'source_symbol' in row:
        assert name.endswith(row['source_symbol'])
        size, h = row['length'], row['sha256']
    else:
        assert row['start'] == va
        size, h = row['end']-va, row['target_body_sha256']
        assert any(name[6:] in line and f'{va:#x}..' in line
                   for line in open('docs/PROGRESS.md'))
    assert digest(text[va-start:va-start+size]) == h
    print('registered', row['id'], size, h)
    return va


def previous(sec):
    idx = std.get_section_index(sec.name)
    prev = next(std.get_section(i) for i in range(idx-1, 0, -1)
                if std.get_section(i).name.startswith('.text.'))
    align = sec['sh_addralign']
    return (code(std, prev) + prev['sh_size'] + align-1) & -align


assert previous(body) == BASE
places = {}
for off, kind, sym in relocations(std, body):
    if sym.name.startswith('_Unwind_'):
        continue
    if sym['st_shndx'] == 'SHN_UNDEF':
        obj = core
        entry = one(core.get_section_by_name('.symtab').get_symbol_by_name(sym.name))
        sec = core.get_section(entry['st_shndx'])
        assert entry['st_value'] == 0 and entry['st_size'] == sec['sh_size']
    else:
        obj = std
        sec = std.get_section(sym['st_shndx'])
    key = sym.name or sec.name
    if key in places:
        continue
    if sec.name.startswith('.text.'):
        addr = code(obj, sec, previous(sec) if 'fmtReNt' in sec.name else None)
    else:
        assert sec.name.startswith('.rodata')
        pos = sym['st_value']
        literal = sec.data()[pos:pos+(sym['st_size'] or sec['sh_size'])]
        prefix = b""
        if sec.name.endswith(".97"):
            prefix = b"".join(obj.get_section(sym["st_shndx"]-k).data() for k in (2, 1))
            literal = prefix + literal
        hits = [ro['sh_addr']+m.start() for m in re.finditer(re.escape(literal), data)]
        print('literal', key, literal.hex(), len(hits), [hex(h) for h in hits[:5]])
        addr = one(hits) + len(prefix)
    places[key] = addr

# Resolve slots using only ELF metadata, never caller displacements.
assert 'libgcc_s.so.1' in [t.needed for t in section('.dynamic').iter_tags('DT_NEEDED')]
versions = {v['vna_other']: v.name for need, aux in section('.gnu.version_r').iter_versions()
            if need.name == 'libgcc_s.so.1' for v in aux}
slots = {}
imports = {}
for table in ('.rela.dyn', '.rela.plt'):
    for r in section(table).iter_relocations():
        loc, typ, idx = r['r_offset'], r['r_info_type'], r['r_info_sym']
        if typ == 8:
            slots[loc] = r['r_addend']
        elif idx:
            version = section('.gnu.version').get_symbol(idx)['ndx']
            if version in versions:
                symbol = section('.dynsym').get_symbol(idx)
                assert symbol['st_shndx'] == 'SHN_UNDEF' and typ in (6, 7)
                imports[symbol.name, typ] = loc
                print('libgcc', symbol.name, versions[version], typ, hex(loc))
                if symbol.name in ('_Unwind_GetIP', '_Unwind_Resume'):
                    assert versions[version] == 'GCC_3.0'
assert len(imports) == 16 and len({s for s, _ in imports}) == 14

got = section('.got')


def slot(addr):
    return one(k for k, v in slots.items() if v == addr and
               got['sh_addr'] <= k < got['sh_addr'] + got['sh_size'])


plt = section('.plt')
stubs = plt.data()
resume = one(plt['sh_addr']+i for i in range(0, len(stubs), 16)
             if stubs[i:i+2] == b'\xff\x25' and
             plt['sh_addr']+i+6+signed(stubs, i+2) == imports['_Unwind_Resume', 7])
# Confirm the differing formatter thunk's tail binding.
pad = registered('std-table-link', 0x167fa70, '_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter3pad')
thunk = one(v for k, v in places.items() if 'fmtReNt' in k)
assert text[thunk-start+13:thunk-start+15] == b'\xff\x25'
assert thunk+19+signed(text, thunk-start+15) == slot(pad)
print('thunk tail', hex(thunk), hex(slot(pad)), hex(pad))

# Distinguish usize from the other slot sharing its implementation.
peer = 0x5ca46a0
peer_name = '_RNvNvMs7_NtNtNtCsjrHSEGnQ3l9_3std3sys6os_str5bytesNtB7_5Slice21check_public_boundary9slow_path'
registered('sysroot-shared-bindings-link', peer, peer_name)
peer_sec = std.get_section_by_name('.text.'+peer_name)
usize = one(k for k in places if 'impjNtB9_' in k)
pos = one(i for i, t, s in relocations(std, peer_sec) if t == 9 and s.name == usize)
chosen = peer+pos+4+signed(text, peer-start+pos)
assert slots[chosen] == places[usize]
other = one(k for k, v in slots.items() if v == places[usize] and k != chosen and
            got['sh_addr'] <= k < got['sh_addr']+got['sh_size'])
print('usize peer', hex(peer), pos, hex(chosen), 'alternative', hex(other))


def link(source, base, fields):
    result = bytearray(source)
    for offset, addr, addend in fields:
        struct.pack_into('<i', result, offset, addr + addend - (base+offset))
    return bytes(result)


def compare(label, source, result, actual):
    assert len(source) == len(actual)
    diff = [i for i, (a, b) in enumerate(zip(source, actual)) if a != b]
    print(label, len(actual), 'raw diff offsets', diff, 'linked diff',
          sum(a != b for a, b in zip(result, actual)), digest(result))
    assert result == actual, label


fields = []
print(NAME, raw.hex())
for i, t, sym in relocations(std, body):
    k = sym.name or std.get_section(sym['st_shndx']).name
    if k == '_Unwind_Resume':
        assert t == 4
        dest = resume
    elif k == '_Unwind_GetIP':
        assert t == 9
        dest = imports[k, 6]
    elif t == 9:
        dest = chosen if k == usize else slot(places[k])
    else:
        dest = places[k]
    fields.append((i, dest, -4))
    print('RELA', i, t, -4, k, hex(dest))

actual = section('.text').data()[BASE-start:BASE-start+len(raw)]
assert len(fields) == 15 and len(raw) == 608
linked = link(raw, BASE, fields)
print('linked', linked.hex())
compare('caller', raw, linked, actual)
wrong = link(raw, BASE, [(i, other if a == chosen else a, d) for i, a, d in fields])
assert wrong != actual
print('wrong slot differences', [i for i in range(len(raw)) if wrong[i] != actual[i]])

# Locate the FDE through the target's binary search table.
hdr = section('.eh_frame_hdr')
h = hdr.data()
assert h[:4] == bytes.fromhex('011b033b')
hb = hdr['sh_addr']
assert hb+4+signed(h, 4) == section('.eh_frame')['sh_addr']
fde = one(hb+y for x, y in struct.iter_unpack('<ii', h[12:12+8*signed(h, 8)]) if hb+x == BASE)
eh = std.get_section_by_name('.eh_frame').data()
symbols = std.get_section_by_name('.symtab')
refs = {}
for r in std.get_section_by_name('.rela.eh_frame').iter_relocations():
    s = symbols.get_symbol(r['r_info_sym'])
    refs[r['r_offset']] = (s['st_shndx'], r['r_info_type'], r['r_addend'])
sf = one(i-8 for i, r in refs.items() if r == (std.get_section_index(body.name), 2, 0))
sc = sf+4-signed(eh, sf+4)
ls_name = '.gcc_except_table.'+NAME
ls = std.get_section_by_name(ls_name).data()
assert refs[sf+17] == (std.get_section_index(ls_name), 2, 0)
assert refs[sc+19] == (std.get_section_index('.data.DW.ref.rust_eh_personality'), 2, 0)
exc = section('.gcc_except_table')
lsda = exc['sh_addr'] + one(m.start() for m in re.finditer(re.escape(ls), exc.data()))
personality = registered('std-vtable-link', 0x5cad7b0, 'rust_eh_personality')
ref = one(k for k, v in slots.items() if v == personality)
frame = section('.eh_frame')
buf = frame.data()
cie_src = eh[sc:sc+32]
cie = frame['sh_addr'] + one(m.start() for m in re.finditer(re.escape(cie_src[:19]), buf)
                            if buf[m.start()+23:m.start()+32] == cie_src[23:] and
                            frame['sh_addr']+m.start()+19+signed(buf, m.start()+19) == ref)
fde_src = eh[sf:sf+80]
assert signed(fde_src, 0) == 76 and signed(fde_src, 12) == len(raw)
print('CIE FDE LSDA DW.ref', *map(hex, (cie, fde, lsda, ref)))
print('source', cie_src.hex(), fde_src.hex(), ls.hex())
for label, addr, src, fix in [('CIE', cie, cie_src, [(19, ref, 0)]),
                              ('FDE', fde, fde_src, [(8, BASE, 0), (17, lsda, 0)])]:
    out = link(src, addr, fix)
    if label == 'FDE':
        out = out[:4]+struct.pack('<I', fde+4-cie)+out[8:]
    j = addr-frame['sh_addr']
    print(label, 'linked', out.hex())
    compare(label, src, out, buf[j:j+len(src)])


def cleanup(table):
    assert table[:3] == b'\xff\xff\x01' and table[3] == len(table)-4
    stream = iter(table[4:])

    def uleb():
        n = shift = 0
        while True:
            b = next(stream)
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7

    rows = []
    end = 0
    while end < len(raw):
        begin, size, landing, action = uleb(), uleb(), uleb(), uleb()
        assert begin == end and size and action == 0
        end = begin+size
        rows.append((begin, end, landing))
    assert end == len(raw) and next(stream, None) is None
    assert rows == [(0, 243, 0), (243, 259, 592), (259, 510, 0),
                    (510, 540, 592), (540, 608, 0)], 'cleanup ranges'
    return rows


rows = cleanup(ls)
print('LSDA', rows)
bad = bytearray(ls)
bad[12] ^= 1
try:
    cleanup(bad)
except AssertionError as err:
    assert str(err) == 'cleanup ranges'
    print('rejected corrupt LSDA landing +1')
else:
    raise AssertionError('corrupt LSDA accepted')

dw = one(std.get_section_by_name('.rela.data.DW.ref.rust_eh_personality').iter_relocations())
assert (dw['r_offset'], dw['r_info_type'], dw['r_addend'],
        symbols.get_symbol(dw['r_info_sym']).name) == (0, 1, 0, 'rust_eh_personality')
print('DW.ref R_X86_64_64 rust_eh_personality +0 -> RELATIVE', hex(personality))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {x.address-BASE: x for x in md.disasm(actual, BASE)}
assert sum(x.size for x in ins.values()) == len(raw)


def walk(root):
    seen = set()
    todo = [root]
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        x = ins[i]
        if x.group(capstone.CS_GRP_JUMP):
            assert x.operands[0].type == capstone.CS_OP_IMM
            todo.append(x.operands[0].imm-BASE)
        if x.mnemonic not in ('jmp', 'ret') and i != 603:
            todo.append(i+x.size)
    return seen


normal = walk(0)
exceptional = walk(592)
assert not normal & exceptional and normal | exceptional == set(ins)
assert sorted(exceptional) == [592, 596, 600, 603]
assert ins[603].mnemonic == 'call' and ins[603].operands[0].imm == resume
assert ins[234].mnemonic == 'call' and ins[234].operands[0].mem.base == capstone.x86.X86_REG_RIP
assert BASE+240+ins[234].disp == imports['_Unwind_GetIP', 6]
protected = []
for i, x in ins.items():
    if x.mnemonic == 'call':
        landing = one(l for a, b, l in rows if a <= i and i+x.size <= b)
        if landing:
            protected.append(i)
        print('call', hex(x.address), x.op_str, 'landing', landing)
assert protected == [253, 531]
for i in sorted(ins):
    if 218 <= i <= 243 or 546 <= i < 554 or i in exceptional:
        print(hex(BASE+i), ins[i].mnemonic, ins[i].op_str.rstrip())
print('CFG instructions normal', len(normal), 'cleanup', len(exceptional))
