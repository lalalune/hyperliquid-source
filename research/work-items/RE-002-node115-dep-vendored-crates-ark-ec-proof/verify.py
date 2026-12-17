"""Static RE-002 cross-check. Run from repository root with python3 -B."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tarfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

packet = Path(__file__).resolve().parent
items = packet.parent



def sha(b):
    return hashlib.sha256(b).hexdigest()


node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__:
    raise RuntimeError('Assertions required')
data = node.read_bytes()
assert sha(data) == digest
print('node115', digest)
inv = json.loads((items/'RE-002-node115-vendor-inventory/inventory.json').read_bytes())
dep, = [x for x in inv['vendored'] if x['directory'] == 'ark-ec']
assert dep['version_in_path'] is None
prov = json.loads((items/'RE-002-build-provenance/provenance-115.json').read_bytes())
fact, = [x for x in prov['facts'] if x['value'] == dict(dir='ark-ec', version_in_path=None)]
assert prov['sha256'] == digest
lock = (items/'RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock').read_bytes()
assert sha(lock) == 'cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc'
pkg, = [x for x in tomllib.loads(lock.decode())['package'] if x['name'] == 'ark-ec']
assert pkg['version'] == '0.5.0'
witness = packet/'locations.json'
if len(sys.argv) > 1:
    archive = Path(sys.argv[1])
    assert sha(archive.read_bytes()) == pkg['checksum']
    with tarfile.open(archive) as tar:
        def read(name):
            return tar.extractfile('ark-ec-0.5.0/' + name).read()
        assert read('LICENSE-MIT') == (packet/'LICENSE-MIT').read_bytes()
        assert json.loads(read('.cargo_vcs_info.json'))['git']['sha1'] == '7ad88c46e859a94ab8e0b19fd8a217c3dc472f1c'
        rows = {}
        for name in dep['source_files']:
            src = read(name)
            rows[name] = dict(sha256=sha(src), lines={
                str(n): line for n, line in enumerate(src.decode().splitlines(), 1)
                if '.unwrap()' in line})
        assert rows == json.loads(witness.read_bytes())
    print('archive verified', pkg['checksum'])
sources = json.loads(witness.read_bytes())
assert sorted(sources) == sorted(dep['source_files'])
with node.open('rb') as f:
    elf = ELFFile(f)
    def section(name):
        s = elf.get_section_by_name(name)
        return s['sh_addr'], s.data()
    ro, strings = section('.rodata')
    base, records = section('.data.rel.ro')
    text, code = section('.text')
    rel = {a: v for a, t, v in struct.iter_unpack('<QQq', section('.rela.dyn')[1]) if t == 8}
prefix = b'/home/ubuntu/hl/code_Mainnet/z_vendor/ark-ec/'
hits = [m.start() for m in re.finditer(b'z_vendor/ark-ec/', strings)]
assert fact['evidence'] == dict(file_offset=hex(data.index(b'z_vendor/ark-ec/')),
                                occurrences=len(hits), section='.rodata')
locations = {}
for name, src in sources.items():
    path = prefix + name.encode()
    addr = ro + strings.index(path)
    assert strings.count(path) == 1
    for slot, ptr in rel.items():
        if ptr == addr:
            size, line, col = struct.unpack_from('<QII', records, slot-base+8)
            assert size == len(path)
            assert src['lines'][str(line)][col-1:].startswith('unwrap()')
            locations[slot] = (name, line, col)
assert len(locations) == 7

starts = {0x5c162b0, 0x5bee2d3, 0x5c87d50, 0x5bee2a0, 0x5bec910,
          0x5c331e0, 0x5c265a0, 0x5c0be80, 0x5bedbd0, 0x1680c10}
bounds = {x['start']: x['end'] for x in eh_frame_records(data)[1] if x['start'] in starts}
assert set(bounds) == starts
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in sorted(bounds.items()):
    body = code[start-text:end-text]
    decoded = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in decoded.values()) == len(body)
    # Intraprocedural reachability with calls allowed to return.
    todo = [start]
    reached = set()
    while todo:
        a = todo.pop()
        if a in reached:
            continue
        reached.add(a)
        i = decoded[a]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dst = i.operands[0].imm
            if start <= dst < end:
                todo.append(dst)
        if i.mnemonic not in ('ret', 'jmp', 'ud2', 'int3') and a+i.size < end:
            todo.append(a+i.size)
    ins.update({a: decoded[a] for a in reached})
    print(f'FDE {start:x}..{end:x} reachable={len(reached)}/{len(decoded)} sha256={sha(body)}')

def seq(a, *expected):
    for op in expected:
        i = ins[a]
        actual = (i.mnemonic+' '+i.op_str).rstrip()
        assert actual == op, (hex(a), actual, op)
        a += i.size
    return a

def rip(a, op):
    i = ins[a]
    assert i.mnemonic == op and i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+i.disp

def provider():
    for va, reg in ((0x5c1636d, 'rbx'), (0x5c16546, 'rdi'), (0x5bee2fc, 'rcx'), (0x5bee2b9, 'rcx')):
        assert ins[va].reg_name(ins[va].operands[0].reg) == reg
    assert rip(0x5c1636d, 'mov') == rip(0x5c16546, 'mov') == 0x64ec358
    assert rel[0x64ec358] == 0x64fe3d8
    seq(0x5c16374, 'mov eax, dword ptr [rbx + 0x10]', 'test eax, eax', 'jne 0x5c16546',
        'mov rsi, qword ptr [rbx]', 'mov rax, qword ptr [rbx + 8]',
        'mov rdx, qword ptr [rsp + 8]', 'mov rcx, qword ptr [rsp + 0x10]',
        'lea rdi, [rsp + 0x30]', 'call qword ptr [rax + 0x40]')
    seq(0x5c1654d, 'call 0x5bee2d3', 'jmp 0x5c1637f')
    seq(0x5bee2df, 'lea rax, [rsp + 0x18]', 'mov qword ptr [rax], rdi',
        'add rdi, 0x10', 'lea rcx, [rsp + 0xf]', 'mov qword ptr [rax + 8], rcx',
        'lea rdx, [rsp + 0x10]', 'mov qword ptr [rdx], rax')
    table = rip(0x5bee2fc, 'lea')
    assert table == 0x64c0088 and rel[rip(0x5bee30d, 'call')] == 0x5c87d50
    seq(0x5c87d61, 'mov qword ptr [rbp - 0x50], rcx', 'mov qword ptr [rbp - 0x48], rdx')
    seq(0x5c87e3c, 'mov rdi, qword ptr [rbp - 0x48]', 'mov rax, qword ptr [rbp - 0x50]',
        'call qword ptr [rax + 0x20]')
    init = rel[table+0x20]
    assert init == 0x5bee2a0
    a = seq(init, 'mov rcx, qword ptr [rdi]', 'mov rax, qword ptr [rcx]',
            'mov qword ptr [rcx], 0', 'test rax, rax', 'je 0x5bee2c5',
            'mov qword ptr [rax], 1')
    vt = rip(a, 'lea')
    seq(a+7, 'mov qword ptr [rax + 8], rcx', 'ret')
    assert vt == 0x64bff60 and rel[vt+0x40] == 0x5bec910
    seq(0x5bed4ed, 'cmp qword ptr [rsp + 0x58], 0', 'mov r14, qword ptr [rsp + 8]',
        'je 0x5bed334', 'lea rdi, [rsp + 0x1c0]', 'lea rsi, [rsp + 0x48]',
        'lea rdx, [rsp + 0x10]', 'call 0x5c331e0', 'lea rdi, [rsp + 0x1c0]',
        'call 0x5c26360', 'test al, al', 'je 0x5bed535',
        'lea rdi, [rsp + 0x280]', 'call 0x5c26470')
    seq(0x5bed535, 'xor eax, eax', 'mov byte ptr [r14 + 8], al')
    for a in (0x5c33259, 0x5c333ef):
        seq(a, 'call 0x5c265a0')
    seq(0x5c3358d, 'call 0x5c0be80', 'test r14, r14', 'je 0x5c338a4', 'imul rbx, r14, 0x68')

provider()
print('Once 64c0088+20 -> 5bee2a0; provider 64bff60+40 -> 5bec910 -> 5c331e0 -> 5c265a0 x2, 5c0be80')

def cursor(a, outer):
    base_reg, ptr = ('r13', 'rbp') if outer else ('r12', 'r14')
    end = 0x5c341bd if outer else {0x5c0c150: 0x5c0f3c7, 0x5c0c300: 0x5c0f3d4}[a]
    seq(a, f'mov {ptr}, qword ptr [{base_reg} + 0x50]',
        f'cmp {ptr}, qword ptr [{base_reg} + 0x60]', f'je {end:#x}',
        f'lea rax, [{ptr} + 0xc0]', f'mov qword ptr [{base_reg} + 0x50], rax')

for head in (0x5c0c150, 0x5c0c300, 0x5c335c0, 0x5c33720):
    cursor(head, head >= 0x5c335c0)
seq(0x5c336eb, 'add r13, 0x68', 'add r12, -0x68', 'jne 0x5c335c0')
seq(0x5c33841, 'add r13, 0x68', 'add rbx, -0x68', 'jne 0x5c33720')
seq(0x5c341bd, 'mov rdi, qword ptr [rsp + 0x10]')
sites = [
    (0x5bedc48, 0x5bee13c, 'models/short_weierstrass/affine.rs', 341),
    (0x5c2677a, 0x5c29ada, 'models/bn/g2.rs', 107),
    (0x5c0c15a, 0x5c0f3c7, 'models/bn/mod.rs', 76),
    (0x5c0c30a, 0x5c0f3d4, 'models/bn/mod.rs', 82),
    (0x5c335c8, 0x5c3359f, 'models/bn/mod.rs', 95),
    (0x5c33728, 0x5c336f9, 'models/bn/mod.rs', 99),
    (0x5c33936, 0x5c341ca, 'pairing.rs', 108),
]
seen = set()
for branch, load, name, line in sites:
    slot = rip(load, 'lea')
    file, n, col = locations[slot]
    assert (file, n) == ('src/'+name, line)
    seen.add(slot)
    shared = line in (95, 99)
    assert ins[load].reg_name(ins[load].operands[0].reg) == ('rax' if shared else 'rdi')
    if shared:
        seq(load+7, 'mov qword ptr [rsp + 0x10], rax')
    target = 0x5c341bd if shared else load
    seq(branch, ('jne ' if line == 108 else 'je ') + hex(target))
    call = 0x5c341c2 if shared else load+7
    assert rip(call, 'call') == 0x64df830 and rel[0x64df830] == 0x1680c10
    print(f'{branch:x}->{target:x} lea={load:x} record={slot:x} {file}:{n}:{col} call={call:x} via 64df830->1680c10')
assert seen == set(locations)

def corrupt(a, offset, value, check):
    original = ins[a]
    buf = bytearray(original.bytes)
    assert buf[offset] != value
    buf[offset] = value
    ins[a], = md.disasm(bytes(buf), a)
    try:
        check()
    except AssertionError:
        print(f'rejected {a:x} {original.bytes.hex()} -> {buf.hex()}')
    else:
        raise RuntimeError('corruption survived')
    finally:
        ins[a] = original

corrupt(0x5c16395, 2, 0x38, provider)
corrupt(0x5c87e44, 2, 0x18, provider)
corrupt(0x5c335ce, 3, 0x80, lambda: cursor(0x5c335c0, True))
