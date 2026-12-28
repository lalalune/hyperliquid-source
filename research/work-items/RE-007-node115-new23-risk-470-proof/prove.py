"""RE-007 #3916. Read-only ELF relocation predictions from disjoint callers."""
import json
import struct
import sys
from pathlib import Path
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'RE-007-node115-risk-question-entry'))
import verify as elf

if not __debug__:
    raise SystemExit("assertions required")
t = elf.Target()
print("RE-007 #3916 #115", elf.TARGET_SHA256, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(base, size):
    assert t.fde_extent(base) == size
    ins = {i.address-base: i for i in md.disasm(t.read(base, size), base)}
    assert sum(i.size for i in ins.values()) == size
    edges = [(i.address, i.operands[0].imm) for i in ins.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert all(dest-base in ins for _, dest in edges if base <= dest < base+size)
    print("FDE", hex(base), size, "instructions", len(ins), "direct jumps", len(edges))
    return ins


def ref(i):
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        assert i.mnemonic == 'call'
        va = op.imm
    else:
        assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
        va = i.address+i.size+op.mem.disp
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, "=>", hex(va))
    return va


# Both pair writers use the same helper family. Their cold blocks put
# subtraction before addition, opposite to the two subjects.
def peers(pair, copy_offset, seq, parent):
    p = decode(pair, 1753)
    assert ref(p[0x33c]) == parent
    return dict(key=ref(p[0x14]), reserve=ref(p[0x146]), write=ref(p[0x255]),
                memcpy=ref(p[copy_offset]), message=ref(p[0x640]), panic_loc=ref(p[0x647]),
                panic=ref(p[0x653]), sub_loc=ref(p[0x6bf]), sub=ref(p[0x6c6]),
                add_loc=ref(p[0x6cc]), add=ref(p[0x6d3]),
                iterator=ref(decode(seq, 589)[0x133]))


bind = peers(0x466e1a0, 0xb1, 0x417c7e0, 0x3c0c1e0)
assert bind == peers(0x4649b80, 0xb5, 0x4175b60, 0x3c03c10)
evidence = Path(__file__).resolve().parents[1]
helpers = {
    'key': 'json-compound-writers-link/linked-comparison.json',
    'write': 'json-bytes-number-link/linked-comparison.json',
    'reserve': 'sort-reverse-link/linked-comparison.json',
    'iterator': 'sysroot-peer-relocations/comparison.json',
}
for role, extent in [('key', 520), ('reserve', 142), ('write', 322), ('iterator', 471)]:
    a = bind[role]
    assert t.fde_extent(a) == extent
    packet = json.loads((evidence / ('RE-002-node115-' + helpers[role])).read_text(encoding="utf-8"))
    assert packet['target_sha256'] == elf.TARGET_SHA256
    rec, = [r for r in packet['records'] if r['id'].endswith(f'-{a:x}')]
    digest = elf.sha(t.read(a, extent))
    assert digest == rec.get('sha256', rec.get('source_body_sha256'))
    print(role, rec['id'], hex(a), extent, digest)

dyn = t.secs['.rela.dyn']
links = {a: (k, b) for a, k, b in struct.iter_unpack('<QQq', elf.rodata(t, dyn['addr'], dyn['size']))}
for role, fn in [('panic', 0x1680e60), ('add', 0x1681da0), ('sub', 0x1681e40)]:
    assert links[bind[role]] == (8, fn)
    print(role, 'GOT RELATIVE', hex(fn))
info, addend = links[bind['memcpy']]
assert info & 0xffffffff == 6 and addend == 0
sym = t.secs['.dynsym']['addr'] + (info >> 32)*24
off, = struct.unpack('<I', elf.rodata(t, sym, 4))
assert elf.rodata(t, t.secs['.dynstr']['addr']+off, 7) == b'memcpy\0'
print('memcpy GLOB_DAT', info >> 32)

# Follow each source PC32 referent, including the nested R_X86_64_64
# file pointer. Identify locations by compiled value, independent of order.
def data_roles(path, name):
    with path.open('rb') as f:
        obj = ELFFile(f)
        syms = obj.get_section_by_name('.symtab')
        relas = {s['sh_info']: s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA'}
        func, = syms.get_symbol_by_name(name)
        roles = {}
        for r in relas[func['st_shndx']].iter_relocations():
            if r['r_info_type'] != 2:
                continue
            s = syms.get_symbol(r['r_info_sym'])
            idx = s['st_shndx']
            data = obj.get_section(idx).data()
            assert s['st_value'] == 0
            if data == b'internal error: entered unreachable code':
                role = 'message'
            else:
                zero, length, line, col = struct.unpack('<QQII', data)
                role = {(664, 42): 'panic_loc', (1979, 9): 'add_loc', (1989, 9): 'sub_loc'}[line, col]
                ptr, = relas[idx].iter_relocations()
                assert (zero, ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 0, 1, 0)
                file = syms.get_symbol(ptr['r_info_sym'])
                raw = obj.get_section(file['st_shndx']).data()
                kind, addr = links[bind[role]]
                raw = raw[file["st_value"]:file["st_value"]+length]
                assert kind == 8 and len(raw) == length == 59
                assert raw == elf.rodata(t, addr, length)
                print(role, 'R_X86_64_64 file+0 RELATIVE', hex(addr), elf.sha(raw))
            assert data == elf.rodata(t, bind[role], len(data))
            print(role, data.hex())
            roles[r['r_offset']] = role
        assert len(set(roles.values())) == 4
        return roles


symbols = {}
for path in sorted(Path('work/r470-map/release/deps').glob('risk_question_sets-*.risk_question_sets.*.rcgu.o')):
    for name, (body, rel) in elf.functions(path.read_bytes()).items():
        if 'serialize_entry' in name or 'Question' in name:
            assert name not in symbols
            symbols[name] = body, rel, path


def calls(parent):
    rel, = [r for n, (_, r, _) in symbols.items() if f'..{parent}$GT$9serialize' in n]
    return [x['symbol'] for x in rel if x['symbol'] in symbols and len(symbols[x['symbol']][0]) == 1313]


first, second = calls('Question')
assert first != second and calls('QuestionSpec') == [second]
q = decode(0x3c0c1e0, 374)
spec = decode(0x3c03c10, 331)
o, so = ref(q[0xd6]), ref(q[0xfc])
assert o != so == ref(spec[0xd1])
patterns = {4: {'serialize_key': 'key', '4next': 'iterator', 'do_reserve_and_handle': 'reserve',
                '5write': 'write'},
            9: {'memcpy': 'memcpy', '5panic': 'panic', 'panic_const_add_overflow': 'add',
                'panic_const_sub_overflow': 'sub'}}


def compare(base, name):
    body, rel, path = symbols[name]
    roles = data_roles(path, name)
    assert len(body) == 1313 and len(rel) == 24
    prior = (evidence / 'RE-007-risk-question-sets/bodies.bin').read_bytes()
    pos = 0 if name == first else 1313
    assert body == prior[pos:pos+1313]
    print(name, 'ET_REL', body.hex())
    # Predict signed fields only. Never modify either input.
    fields = {}
    for r in rel:
        k, off, sym = r['kind'], r['offset'], r['symbol']
        assert r['width'] == 4 and r['addend'] == -4 and body[off:off+4] == bytes(4)
        if k == 2:
            role = roles[off]
        else:
            role, = [v for s, v in patterns[k].items() if s in sym]
        fields[off] = role
        print(off, {2:'PC32',4:'PLT32',9:'GOTPCREL'}[k], -4, sym, role, hex(bind[role]))
    assert set(fields.values()) == set(bind)
    ordinary = set(range(len(body))) - {a+i for a in fields for i in range(4)}
    assert len(ordinary) == 1217

    def differences(dst, bindings):
        diff = {i for i in ordinary if body[i] != dst[i]}
        for a, role in fields.items():
            expected = struct.pack('<i', bindings[role]-4-(base+a))
            diff.update(a+i for i in range(4) if expected[i] != dst[a+i])
        return sorted(diff)

    ins = decode(base, len(body))
    dst = t.read(base, len(body))
    raw = [i for i, v in enumerate(body) if dst[i] != v]
    print(hex(base), 'raw differences', len(raw), raw)
    assert not differences(dst, bind)
    for a, role in fields.items():
        i, = [i for j, i in ins.items() if j+i.size == a+4]
        assert ref(i) == bind[role]
    wrong = differences(dst, dict(bind, write=0x4301950))
    assert wrong
    print('alternate itoa 0x4301950 mismatches', wrong)
    for a in [0, *fields]:
        bad = bytearray(dst)
        bad[a] ^= 1
        assert differences(bad, bind) == [a]
    print('rejected opcode and 24 individual field corruptions, predicted 1313/1313', elf.sha(dst))


compare(o, first)
compare(so, second)
