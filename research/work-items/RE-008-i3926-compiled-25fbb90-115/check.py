"""MIT. Offline RE-008 #3926 payload provenance, ELF VAs. Run from repo root."""
from hashlib import file_digest, sha256
from pathlib import Path
from struct import pack, unpack
import json
import sys
import capstone as cs

if not __debug__ or cs.__version__ != '5.0.7':
    raise RuntimeError('requires assertions and Capstone 5.0.7')
items = Path('research/work-items')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
f = open('artifacts/node/115/hl-node', 'rb')
digest = file_digest(f, 'sha256').hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest, 'capstone', cs.__version__)


def read(at, n):
    f.seek(at)
    b = f.read(n)
    assert len(b) == n
    return b


def decode(b, a):
    ins = {i.address: i for i in md.disasm(b, a)}
    assert sum(i.size for i in ins.values()) == len(b)
    return ins


def body(a, n):
    h = 0xb9ea40
    fmt, _, count = unpack('<4siI', read(h, 12))
    assert fmt.hex() == '011b033b'
    lo, hi = 0, count
    while lo < hi:
        m = (lo + hi) // 2
        key, entry = unpack('<ii', read(h + 12 + m*8, 8))
        if key+h < a:
            lo = m+1
        else:
            hi = m
    key, entry = unpack('<ii', read(h + 12 + lo*8, 8))
    pc, length = unpack('<iI', read(h+entry+8, 8))
    assert key+h == a == pc+h+entry+8 and length == n
    b = read(a-4096, n)
    print('fde', hex(a), n, sha256(b).hexdigest())
    return decode(b, a)


def dest(i):
    assert i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def literal(i, text):
    assert i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip')
    a = i.address+i.size+i.disp
    assert read(a, len(text)) == text
    return hex(a)


def onward(ins, start):
    # Straight-line success path, including local jumps.
    for _ in range(160):
        i = ins[start]
        yield i
        if i.mnemonic == 'ret':
            return
        start = dest(i) if i.mnemonic == 'jmp' else start+i.size


def trace(ins, start, base, offset, stop, reserve, verbose=True):
    # Track only the input pointer and the loaded qword. All other writes
    # kill provenance. SysV calls preserve only callee-saved registers.
    todo = [(start, {base: 'ptr'}, (), ())]
    paths = []
    while todo:
        pc, regs, events, cold = todo.pop()
        for _ in range(160):
            i = ins[pc]
            nxt = pc+i.size
            op = i.operands
            if pc == stop:
                assert i.mnemonic == 'call' and regs.get('rdi') == 'value'
                paths.append((events, cold))
                break
            if i.mnemonic == 'je':
                todo.append((dest(i), regs.copy(), events, cold))
            elif i.mnemonic == 'jmp':
                nxt = dest(i)
            elif i.mnemonic == 'call':
                if dest(i) == reserve or (reserve is None and pc > stop):
                    cold += (pc,)
                else:
                    events += (('escape', pc),)
                regs = {k: v for k, v in regs.items() if k in ('rbx','rbp','r12','r13','r14','r15')}
            else:
                assert i.mnemonic in ('mov','lea','cmp','inc','test','add','sub','xor')
                old = regs.copy()
                for reg in i.regs_access()[1]:
                    name = i.reg_name(reg)
                    if name.startswith('e'):
                        name = 'r'+name[1:]
                    if name.startswith('r') and name.endswith('d'):
                        name = name[:-1]
                    regs.pop(name, None)
                if i.mnemonic == 'mov':
                    d, s = op
                    if d.type == cs.CS_OP_MEM and s.type == cs.CS_OP_IMM and s.imm == 58:
                        events += (('colon', pc),)
                    if d.type == cs.CS_OP_REG and d.size == 8:
                        if s.type == cs.CS_OP_REG and i.reg_name(s.reg) in old:
                            regs[i.reg_name(d.reg)] = old[i.reg_name(s.reg)]
                        if s.type == cs.CS_OP_MEM and old.get(i.reg_name(s.mem.base)) == 'ptr':
                            assert s.mem.disp == offset and not s.mem.index and s.size == 8
                            regs[i.reg_name(d.reg)] = 'value'
                            events += (('load', pc),)
            pc = nxt
        else:
            raise ValueError('path limit')
    events, = set(e for e, _ in paths)
    assert sorted(k for k, _ in events) == ['colon','escape','load']
    assert len(set(c for _, c in paths)) == 16 and len(paths) == (24 if offset == 0 else 16)
    if verbose:
        print('paths', len(paths), 'start', hex(start), 'reserve sites',
              *map(hex, sorted({p for _, c in paths for p in c})))
        for k, pc in events + (('format', stop),):
            i = ins[pc]
            print(k, hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    return dict(events)


if sys.argv[1:] == ['baseline']:
    old = items/'RE-008-i3926-mempool-event-reports'
    raw = (old/'unequal.bin').read_bytes()
    assert sha256(raw).hexdigest() == '88cbbc4246cc86924cebbfa3e95f1a6f135a0a2867175b4b1c774c1701ccaf57'
    b = raw[1636:]
    assert len(b) == 10330 and sha256(b).hexdigest() == '809253015e399070239e6434acce0f3eb75bc69c4daa158a9450c4a73bc6f79a'
    print('complete retained section', len(b), sha256(b).hexdigest())
    records = (old/'records.json').read_bytes()
    assert sha256(records).hexdigest() == '2439f881d9e63f63b4aafb12f519d3b0ffa224457e50ca9a98e96ca635d10f5d'
    rows = json.loads(records)['error_map']['labels']
    ins = decode(b, 0)
    assert ins[17].op_str == 'r14, rdi'
    for tag in (40, 41):
        start = rows[tag]['object_offset']
        assert rows[tag]['tag'] == tag
        print(tag, rows[tag]['name'])
        e = trace(ins, start, 'r14', 8, 0xcbc, None)
        assert e['load'] < e['escape'] < e['colon']
    log = (items/'RE-008-i3926-pair23-B-error-dispatch/offline.log').read_bytes()
    assert sha256(log).hexdigest() == 'c2bf57232dbd97e68f4063f776c1e192fb06bbc3b559b1481efac40b5f7f7433'
    print('prior logged builds only')
    for line in log.decode().splitlines():
        if line.startswith('probe '):
            print(line)
    sys.exit()

def reject_change(ins, pc, replacement, *args):
    original = ins[pc]
    changed = decode(replacement, pc)
    assert len(changed) == 1 and len(replacement) == original.size
    try:
        trace(ins | changed, *args, verbose=False)
    except AssertionError:
        print('rejected', hex(pc), original.bytes.hex(), replacement.hex())
        return
    raise ValueError('mutation passed')


assert not sys.argv[1:]
for parent, size, table, base, reserve, hard, wrapper, count in [
    (0x25fbb90, 10646, 0x5f0c44, 'rbx', 0x231e050, 0x274b890, 370, 0x262cc10),
    (0x5a72eb0, 10812, 0x939740, 'r14', 0x5963a10, 0x4d6de30, 384, 0x5ab1930),
]:
    ins = body(parent, size)
    assert ins[parent+17].op_str == base+', rdi'
    assert parent+30+ins[parent+23].disp == table
    assert [ins[parent+j].op_str for j in (20,30,34,37)] == [
        'eax, byte ptr [rdi]', 'rax, dword ptr [rcx + rax*4]', 'rax, rcx', 'rax']

    def arm(tag):
        return table+unpack('<i', read(table+4*tag, 4))[0]

    def calls(tag, n):
        out = []
        for i in onward(ins, arm(tag)):
            if i.mnemonic == 'call':
                out.append(i)
                if len(out) == n:
                    return out
        raise ValueError(tag)

    field = calls(0, 2)[1]
    nested = body(dest(field), wrapper)
    jump = next(i for i in onward(nested, dest(field)) if i.mnemonic == 'jmp')
    assert dest(jump) == hard
    print('tag0', hex(field.address), hex(dest(field)), hex(jump.address), hex(hard))
    fields = body(hard, 284)
    narrow = body(count, 51)
    assert dest(calls(43, 3)[2]) == count
    print('tag43', literal(narrow[count+8], b'n_bytes'), hex(dest(narrow[count+20])))
    predicted = {}
    for name, off, length in [(b'version', 55, 492), (b'round', 96, 486)]:
        key = fields[hard+off]
        call = fields[hard+off+20]
        assert call.mnemonic == 'call' and fields[hard+off+12].operands[1].imm == len(name)
        entry = dest(call)
        print(name.decode(), literal(key, name), hex(call.address), hex(entry))
        if name == b'version':
            assert dest(narrow[count+20]) == entry
        code = body(entry, length)
        assert code[entry+17].mnemonic == 'je' and code[entry+23].op_str == 'rbx, rcx'
        e = trace(code, entry+23, 'rcx', 0, entry+178, reserve)
        assert e['escape'] < e['load'] and (e['load'] > e['colon']) == (name == b'round')
        if name == b'version':
            # Break the restore after the colon reserve only.
            restore = entry+386
            assert code[restore].op_str == 'rdi, r14'
            reject_change(code, restore, bytes.fromhex('4c89ff'),
                          entry+23, 'rcx', 0, entry+178, reserve)
        predicted[e['load'] > e['colon']] = dest(code[entry+178])
    assert len(set(predicted.values())) == 2
    for tag, text in [(40, b'MissingValidatorSetRound'), (41, b'BlockTooManyTxs')]:
        esc, fmt = calls(tag, 2)
        key = next(i for i in onward(ins, arm(tag)) if i.mnemonic == 'lea' and 'rip' in i.op_str)
        print('tag', tag, text.decode(), literal(key, text))
        assert ins[key.address+key.size].operands[1].imm == len(text)
        e = trace(ins, arm(tag), base, 8, fmt.address, reserve)
        late = e['load'] > e['colon']
        assert late == (tag == 40) and late == (e['load'] > e['escape'])
        bad = ins[e['load']].bytes.copy()
        assert bad[-1] == 8
        bad[-1] = 16
        reject_change(ins, e['load'], bad, arm(tag), base, 8, fmt.address, reserve)
        want, got = predicted[late], dest(fmt)
        print('prediction', hex(want), 'observed', hex(got), 'equal', want == got)
        assert (want == got) == (tag == 40 or parent == 0x25fbb90)

        for label, target in [('nested', want), ('swapped', predicted[not late])]:
            field = pack('<i', target - fmt.address - 5)
            equal = field == fmt.bytes[1:]
            print(label, field.hex(), 'observed', fmt.bytes[1:].hex(), 'equal', equal)
            assert equal == (label == 'nested' and (tag == 40 or parent == 0x25fbb90))
