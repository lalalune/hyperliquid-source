"""Static RE-005 #3907. Run from the repository root, with assertions enabled."""
from hashlib import sha256
from pathlib import Path
from struct import unpack, pack
import subprocess
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
digest = sha256(node.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-005 #3907 Linux x86-64 #115', digest)
elf = ELFFile(node.open('rb'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(a, n):
    elf.stream.seek(next(elf.address_offsets(a)))
    b = elf.stream.read(n)
    assert len(b) == n
    return b


def fde(f, a, size, lsda=None):
    length, back, rel, n = unpack('<IIiI', read(f, 16))
    cie = f + 4 - back
    assert length >= 16
    assert f + 8 + rel == a and n == size
    if lsda:
        assert cie == 0x103d604 and read(cie + 9, 5) == b'zPLR\0'
        aug, ptr = unpack('<Bi', read(f + 16, 5))
        assert aug == 4 and f + 17 + ptr == lsda
    else:
        assert cie == 0xca6ed8 and read(cie + 9, 3) == b'zR\0'
    print(f'FDE {f:#x} [{a:#x},{a+n:#x}) cie={cie:#x} lsda={lsda or 0:#x}')
    return read(f, length + 4)


def table(b):
    assert b[:2] == b'\xff\x9b' and b[3] == 1 and b[4] + 5 <= len(b)
    data = b[5:5+b[4]]
    pos = 0

    def leb():
        nonlocal pos
        v = 0
        for shift in range(0, 35, 7):
            x = data[pos]
            pos += 1
            v |= (x & 127) << shift
            if x < 128:
                return v
        raise ValueError("ULEB overflow")

    rows = []
    while pos < len(data):
        rows.append(tuple(leb() for _ in range(4)))
    return rows


def landing(rows, offset):
    hits = [(pad, action) for lo, n, pad, action in rows if lo <= offset < lo+n]
    if len(hits) > 1:
        raise ValueError("landing offset is ambiguous")
    return hits[0] if hits else None


def decode(a, n, roots, stops=()):
    ins = {i.address: i for i in md.disasm(read(a, n), a)}
    assert sum(i.size for i in ins.values()) == n
    pending, seen = [a, *roots], set()
    while pending:
        p = pending.pop()
        if p in seen:
            continue
        seen.add(p)
        i = ins[p]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            q = i.operands[0].imm
            if a <= q < a+n:
                pending.append(q)
            else:
                assert i.mnemonic == 'jmp'
        if p not in stops and i.mnemonic not in ('jmp', 'ret') and p+i.size < a+n:
            pending.append(p+i.size)
    assert all(i.mnemonic in ('nop', 'cs nop') or p in seen for p, i in ins.items())
    return ins


code = {}
# Originating frame, protected call, cleanup entry, cleanup call, resume, terminate.
frames = [
    (0x13be61c, 0x5b56660, 748, 0x3f70c0, 0x5b56865, 0x5b5692e, 0x5b56939, 0x5b56941, 0x5b56946),
    (0x13b7edc, 0x5b1fc50, 443, 0x3f32c4, 0x5b1fcc2, 0x5b1fdeb, 0x5b1fdf8, 0x5b1fe00, 0x5b1fe05),
    (0x13b7af8, 0x5b1e320, 272, 0x3f3070, 0x5b1e3b6, 0x5b1e413, 0x5b1e41d, 0x5b1e425, 0x5b1e42a),
]


def dest(p):
    i = code[p]
    assert i.mnemonic in ('call', 'jmp')
    x = i.operands[0]
    if x.type == X86_OP_IMM:
        return x.imm
    assert x.type == X86_OP_MEM and x.mem.base == X86_REG_RIP
    return p + i.size + x.mem.disp


for f, a, n, l, call, pad, drop, resume, abort in frames:
    fde(f, a, n, l)
    b = read(l, 5 + read(l + 4, 1)[0])
    rows = table(b)
    code.update(decode(a, n, [a+r[2] for r in rows if r[2]], (resume, abort)))
    for site, target, action in [(call, pad, 0), (drop, abort, 1)]:
        assert code[site].mnemonic == 'call'
        assert landing(rows, site + code[site].size - 1 - a) == (target-a, action)
    assert dest(resume) == 0x63f0a50 and dest(abort) == 0x64df4c0
    print('LSDA', b.hex(), rows, f'{call:#x}->{pad:#x} cleanup={dest(drop):#x}')
    if a == 0x5b56660:
        assert landing(rows, 0x5b56703-a) == (0, 0)
        bad = bytearray(b)
        bad[13] ^= 1  # low bit of the vector call's landing offset
        assert landing(table(bad), call+4-a) == (pad-a+1, 0)
        assert pad+1 not in code
        try:
            decode(a, n, [a+r[2] for r in table(bad) if r[2]], (resume, abort))
        except KeyError as error:
            assert error.args == (pad+1,)
        else:
            raise AssertionError('invalid landing accepted')
        print('control: corrupt vector LSDA lands inside instruction, rejected')

assert dest(0x5b566ff) == 0x59d5ea0 and dest(0x5b56865) == 0x5824c60
assert dest(0x5b1fcc2) == 0x5b1e320
for p, expected in [
    (0x5b5684b, 'mov qword ptr [rsp + 0x360], r14'),
    (0x5b56872, 'cmp al, 0x12'), (0x5b56874, 'jne 0x5b568ce'),
    (0x5b56903, 'je 0x5b5691c'), (0x5b5690d, 'shl r14, 5'),
    (0x5b5691c, 'lea rdi, [rsp + 0x378]'), (0x5b56931, 'lea rdi, [rsp + 0x360]'),
    (0x5b1fcc7, 'mov rax, qword ptr [rbx + 0x90]'), (0x5b1fdee, 'add rbx, 0x90'),
    (0x5b1e3cd, 'mov rax, qword ptr [rbx + 0x68]'), (0x5b1e416, 'add rbx, 0x68'),
    (0x5b1e3d6, 'add rbx, 0x70'), (0x5b1e3f4, 'imul rsi, rax, 0x68'),
]:
    i = code[p]
    assert i.mnemonic + ' ' + i.op_str == expected, (p, i.op_str)
    print(hex(p), expected)

# Infer all symbol destinations before opening any candidate body.
peers = {
    '_rjem_sdallocx': [0x5b56916, 0x5b1fd19, 0x5b1e385, 0x5b1e403],
    'tail..Parent': [0x5b56924],
    'dying_next': [0x5b1fd96, 0x5b1fdd6, 0x5b1e3b6],
    'BTreeMap': [0x5b1e3e6],
}
bindings = {}
for name, sites in peers.items():
    bindings[name], = {dest(p) for p in sites}
    print(name, [hex(p) for p in sites], '=>', hex(bindings[name]))
slot = bindings['_rjem_sdallocx']
rela = elf.get_section_by_name('.rela.dyn')
# RELATIVE entries are sorted in this capture.
lo, hi = 0, rela.num_relocations()
while lo < hi:
    mid = (lo+hi)//2
    r = rela.get_relocation(mid)
    if r['r_offset'] < slot:
        lo = mid+1
    else:
        hi = mid
r = rela.get_relocation(lo)
assert r['r_offset'] == slot and r['r_info_type'] == 8 and r['r_addend'] == 0x635de30
for f, a, n, l in [(0x102d9c8, r['r_addend'], 165, None),
                   (0x132eb88, bindings['dying_next'], 938, 0x395ca0),
                   (0x1336df0, bindings['BTreeMap'], 849, 0x39bac4),
                   (0x139e17c, 0x59d5ea0, 1654, 0x3e1390)]:
    fde(f, a, n, l)
assert bindings['tail..Parent'] == frames[1][1]

windows = [
    ('tail..Signed', 0x5b56939, 0xfcf65c, 44, ['_rjem_sdallocx', 'tail..Parent']),
    ('option..Option', 0x5b1fdf8, 0xfd177c, 187, ['_rjem_sdallocx', 'dying_next']),
    ('tail..Votes', 0x5b1e41d, 0xfd0218, 39, ['BTreeMap', '_rjem_sdallocx']),
]


def extract(objects, token):
    (obj, idx, sec), = [(o, j, s) for o in objects for j, s in enumerate(o.iter_sections())
                     if s.name.startswith('.text.') and 'drop_in_place' in s.name and token in s.name]
    syms = obj.get_section_by_name('.symtab')
    rels = []
    for rel in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        sym = syms.get_symbol(rel['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        assert sym['st_value'] == 0
        rels.append((rel['r_offset'], rel['r_info_type'], name, rel['r_addend']))
    framesec = obj.get_section_by_name('.eh_frame').data()
    start, = [r['r_offset']-8 for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
              if syms.get_symbol(r['r_info_sym'])['st_shndx'] == idx and r['r_addend'] == 0]
    length, back = unpack('<II', framesec[start:start+8])
    cie = start + 4 - back
    assert framesec[cie:cie+24] == read(0xca6ed8, 24)
    return sec.data(), rels, framesec[start:start+4+length]


def compare(objects, negative):
    total = raw = equal = 0
    for token, site, f, n, roles in windows:
        a = dest(site)
        linked = fde(f, a, n)
        ins = decode(a, n, [])
        code.update(ins)
        target = read(a, n)
        body, rels, frame = extract(objects, token)
        print(token, 'raw object', body.hex())
        print('RELA offset/type/symbol/addend', rels)
        assert len(body) == n and len(rels) == 2
        diffs = [i for i in range(n) if body[i] != target[i]]
        fields = {i for off, *_ in rels for i in range(off, off+4)}
        outside = sorted(set(diffs) - fields)
        print('raw differences', diffs, 'outside fields', len(outside))
        if negative:
            assert bool(outside) == (token != 'tail..Signed')
            continue
        assert not outside and len(fields) == 8
        print('target sha256', sha256(target).hexdigest())
        assert frame[:4] == linked[:4] and frame[12:] == linked[12:]
        print('FDE object', frame.hex(), 'linked', linked.hex())
        for (off, kind, symbol, addend), role in zip(rels, roles):
            assert role in symbol and addend == -4 and body[off:off+4] == bytes(4)
            assert kind == (9 if role == '_rjem_sdallocx' else 4)
            predicted = bindings[role] + addend - (a + off)
            inst, = [i for i in ins.values() if i.address + i.size == a + off + 4]
            assert dest(inst.address) == bindings[role]
            assert pack('<i', predicted) == target[off:off+4]
            print(f'+{off:#x} {inst.mnemonic} {role} disp={predicted} equal')
            if role == 'dying_next':
                wrong = bindings['BTreeMap'] + addend - (a + off)
                assert pack('<i', wrong) != target[off:off+4]
                print('control: substituting timeout tree drop for iterator rejected')
        raw += n-len(diffs)
        equal += n-len(outside)
        total += n
        print(f'{a:#x} raw={n-len(diffs)}/{n} placed={n}/{n}')
    if not negative:
        assert equal == total == 270
        print(f'3 cleanup FDEs raw={raw}/{total} outside RELA=246/246 placed={equal}/{total}')


rust = ['rustc', '+1.95.0']
version = subprocess.check_output(rust+['-vV'], text=True)
assert 'host: x86_64-unknown-linux-gnu' in version and 'release: 1.95.0' in version
print(version.strip())
common = rust + ['--edition=2021', '-O', '-Coverflow-checks=yes', '-Clto=thin']
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp)
    for negative in [True, False]:
        args = (['--crate-type=lib', '--emit=obj', '-Crelocation-model=pie',
                 '-Cllvm-args=-inline-cold-callsite-threshold=45'] if negative else
                ['--crate-type=cdylib', '-Ccodegen-units=16', '-Csave-temps'])
        print(' '.join(common + args), 'tail.rs')
        subprocess.run(common + args + ['--out-dir', tmp, str(here/'tail.rs')], check=True)
        files = [out/'tail.o'] if negative else sorted(out.glob('tail.tail.*.o'))
        compare([ELFFile(p.open('rb')) for p in files], negative)
