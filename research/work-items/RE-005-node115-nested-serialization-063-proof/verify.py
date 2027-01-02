"""Offline RE-005 #3907. Compare fields algebraically, never rewrite text."""
import hashlib
import json
from pathlib import Path
import struct
import tomllib

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def lib(crate):
    manifest = tomllib.loads((crate / 'Cargo.toml').read_text())
    return (crate / manifest['lib']['path']).read_bytes()


parent = Path('src/node115-gossip-rpc-request')
dep = tomllib.loads((parent / 'Cargo.toml').read_text())['dependencies']['node115-u64-reader-state']
reader = lib(parent / 'reader')
check(lib(parent / dep['path']).splitlines()[:len(reader.splitlines())] == reader.splitlines(), 'adapter drift')
check(lib(parent).count(b'reader.read_u64()') == 2, 'parent reader use')
print('reader source', sha(reader))
prior = Path(__file__).resolve().parent.parent / 'RE-008-i3926-consensus-bincode-vec-decoders-115'
records = (prior / 'records.json').read_bytes()
objects = (prior / 'bodies.bin').read_bytes()
check(sha(records) == 'b58783f45a72d2f682155fc20aa3fd45b1998b40142bffde11e6fee3a559d422', 'records')
check(sha(objects) == 'ef0005a227e0e1ca53a992f0022d1ced0a716be6c69442efa4c1d535594e1144', 'sections')
rows = {int(w['start'], 16): w for w in json.loads(records)['windows']}
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
check(sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'node')
print('node', sha(image), 'capstone', cs.__version__)
with node.open('rb') as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name('.text')
    bias = text['sh_addr'] - text['sh_offset']
    eh = elf.get_section_by_name('.eh_frame')
    rel = elf.get_section_by_name('.rela.dyn').data()
relative = {addr: value for addr, info, value in struct.iter_unpack('<QQq', rel) if info == 8}
index = {}
for line in Path('work/index/node-115-fde.tsv').read_text().splitlines():
    if line.startswith('0x'):
        a, z, _, _, f, cie, *_ = line.split()
        index[int(a, 16)] = tuple(int(v, 16) for v in (z, f, cie))
catalogue = {w['start']: w for w in json.loads(
    Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(a, peer=True):
    z, f, cie = index[a]
    off = f - eh['sh_addr'] + eh['sh_offset']
    length, back, delta, size = struct.unpack_from('<IIiI', image, off)
    check(length >= 12 and f + 4 - back == cie and f + 8 + delta == a and a + size == z, 'FDE')
    data = image[a-bias:z-bias]
    w = catalogue[a]
    check(w['end'] == z and sha(data) == w['target_body_sha256'], 'window')
    if peer:
        check(w['raw_equal'], 'peer not exact')
    return data


def decode(a, data):
    ins = {i.address: i for i in md.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), 'incomplete disassembly')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            check(i.operands[0].imm in ins, 'branch outside instruction starts')
    return ins


def reference(i):
    if i.mnemonic == 'call' and not i.operands:
        raise ValueError('call without operands')
    if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    check(i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP
                                  for o in i.operands), 'expected RIP reference')
    return i.address + i.size + i.disp


def source(a):
    w = rows[a]
    start = w['bodies_bin_offset']
    data = objects[start:start+w['size']]
    check(sha(data) == w['source_body_sha256'], 'object hash')
    fields = []
    for r in w['relocations']:
        o = r['offset']
        check(r['width'] == 4 and r['addend'] == -4 and data[o:o+4] == bytes(4), 'RELA')
        fields.append((o, r['type'], r['symbol']))
    return data, fields


# Same-build disjoint hash-vector specialization supplies symbol bindings.
peer = 0x5824340
ins = decode(peer, body(peer))
common = {}
for o, kind, sym in source(peer)[1]:
    i, = [i for i in ins.values() if i.address + i.size == peer + o + 4]
    dest = reference(i)
    check(common.setdefault((kind, sym), dest) == dest, 'inconsistent peer')
scalar = 0x5821250
body(scalar)
request = decode(0x5aac6a0, body(0x5aac6a0))
calls = [i.address for i in request.values() if i.mnemonic == 'call'
         and i.operands[0].type == X86_OP_IMM and reference(i) == scalar]
check(calls == [0x5aac726, 0x5aac73e], 'request payload calls')
print('request', *(hex(c) for c in calls), '->', hex(scalar))
check(any('u64' in s and dst == scalar for (_, s), dst in common.items()), 'u64 peer')
other = decode(0x232dd30, body(0x232dd30))
check(reference(other[0x232dd4c]) == 0x2cd7ac0 and other[0x232de51].op_str == 'rax, 0x28', 'peer stride')
growth40 = reference(other[0x232dec0])
body(0x5a8e7c0)


def plan(a, stride, destructor, grow):
    data, fields = source(a)
    code = decode(a, data)
    drops = decode(destructor, body(destructor))
    growth = decode(grow, body(grow))
    for block, op, reg, val in [(code, 'cmp', 'rax', stride), (code, 'add', 'r14', stride),
                                (drops, 'add', 'r12', stride), (growth, 'mov', 'r8d', 8),
                                (growth, 'mov', 'r9d', stride)]:
        check(any(i.mnemonic == op and i.op_str.startswith(reg + ', ')
                  and i.operands[1].type == X86_OP_IMM and i.operands[1].imm == val
                  for i in block.values()), 'layout')
    arc, = [reference(i) for i in drops.values() if i.mnemonic == 'mov' and i.op_str.startswith('rbp, qword ptr [rip')]
    check(relative[arc] == 0x5a8e7c0, 'Arc slow path')
    cleanup = reference(list(drops.values())[-1])
    check(cleanup == reference(other[0x232df6a]), 'cleanup peer')
    slots = sorted(k for k, v in relative.items() if v == grow)
    print(f'{a:#x} stride={stride} drop={destructor:#x} grow={grow:#x} aliases={len(slots)}')
    result = {}
    for o, kind, sym in fields:
        i, = [i for i in code.values() if i.address + i.size == a + o + 4]
        check((kind == 4 and i.mnemonic == 'call' and i.imm_size == 4) or
              (kind in (2, 9) and i.disp_size == 4), 'field site')
        if 'grow_one' in sym:
            dest = growth40 if stride == 40 else None
            check(dest in slots if dest else len(slots) > 1, 'growth slot')
        elif 'drop_slow' in sym:
            dest = arc
        elif 'panic_in_cleanup' in sym:
            dest = cleanup
        elif kind == 4 and not sym:
            dest = destructor
        else:
            dest = common[kind, sym]
        result[o] = dest
    return data, result, slots


def compare(a, data, result, slots, actual):
    check(len(data) == len(actual), 'extent')
    remaining = set(range(len(data)))
    for o, dest in result.items():
        field = actual[o:o+4]
        if dest is None:
            check(a + o + 4 + struct.unpack('<i', field)[0] in slots, 'growth helper')
            continue
        check(field == struct.pack('<i', dest - 4 - (a + o)), f'field +{o:#x}')
        remaining.difference_update(range(o, o+4))
    return sorted(o for o in remaining if data[o] != actual[o])


plans = {0x5824840: plan(0x5824840, 40, 0x57d8340, 0x5962770),
         0x5824c60: plan(0x5824c60, 8, 0x57e36f0, 0x5962380)}
for a, (data, result, slots) in plans.items():
    actual = body(a, False)
    code = decode(a, actual)
    first = next(i for i in code.values() if i.mnemonic == 'call')
    check(reference(first) == scalar, 'length call')
    raw = sum(x == y for x, y in zip(data, actual))
    left = compare(a, data, result, slots, actual)
    check(set(left) <= {k+n for k, dst in result.items() if dst is None for n in range(4)}, 'non-field mismatch')
    check((raw, left) == {0x5824840: (745, []), 0x5824c60: (646, [304, 305, 306])}[a], 'residual drift')
    print(f'{a:#x} insns={len(code)} length_call={first.address:#x} original={raw}/{len(data)} residual={left}')
    print('offset/type:binding', ' '.join(f'{o:x}/{t}:' + (f'{result[o]:x}' if result[o] else 'open')
                                         for o, t, _ in source(a)[1]))
    for o in (min(result), next(k for k, v in result.items() if v in (0x57d8340, 0x57e36f0))):
        bad = bytearray(actual)
        bad[o] ^= 1
        try:
            compare(a, data, result, slots, bad)
        except ValueError as exc:
            check(str(exc) == f'field +{o:#x}', 'wrong rejection')
            print('rejected corrupted', exc)
        else:
            raise ValueError('corrupt field accepted')

# A valid same-helper GOT alias is still the wrong placement for the 40-byte reader.
a = 0x5824840
data, result, slots = plans[a]
alternate = dict(result)
alternate[0x196] = next(slot for slot in slots if slot != growth40)
try:
    compare(a, data, alternate, slots, body(a, False))
except ValueError as exc:
    check(str(exc) == 'field +0x196', 'alias rejection')
    print('rejected same-helper alias', hex(alternate[0x196]), exc)
else:
    raise ValueError('wrong GOT alias accepted')
