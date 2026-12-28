"""Read #115 as data. Run from the repository root with Python 3.12, Capstone 5.0.7."""
from hashlib import file_digest, sha256
from pathlib import Path
from struct import unpack
import capstone as cs

if not __debug__ or cs.__version__ != '5.0.7':
    raise RuntimeError('use Python assertions and Capstone 5.0.7')

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base = Path('research/work-items')
for packet, expected, prefixes in [
    ('i3926-mempool-event-reports', 'fc66e18eb0a03e0d724c7ab15233d20601ed5f8985191163d7020c6e6352044b',
     ('consensus error 46', 'outside 0x25fbb90')),
    ('node115-error-ip', 'a92be2b2117ea10cb78cf90b46011166cec722339ddbe587ae9c74ee4ae5a587',
     ('arm bytes ', 'arm 40 ', 'arm 41 ', 'edges 0x25fc3e6', 'edges 0x25fc85e')),
]:
    raw = (base / ('RE-008-' + packet) / 'offline.log').read_bytes()
    assert sha256(raw).hexdigest() == expected
    print(packet, expected)
    for line in dict.fromkeys(raw.decode().splitlines()):
        if line.startswith(prefixes):
            print(line)

elf = open('artifacts/node/115/hl-node', 'rb')
assert file_digest(elf, 'sha256').hexdigest() == digest
print('RE-008 #115', digest)


def read(off, n):
    elf.seek(off)
    data = elf.read(n)
    assert len(data) == n
    return data


def frame(start, size):
    # .eh_frame_hdr signed data-relative search entries, pcrel sdata4 FDE PC
    h = 0xb9ea40
    fmt, delta, count = unpack('<4siI', read(h, 12))
    assert fmt.hex() == '011b033b' and h + 4 + delta == 0xca6ed8
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        key, rel = unpack('<ii', read(h + 12 + 8 * mid, 8))
        if h + key == start:
            f = h + rel
            length, cie, pc, span = unpack('<IIiI', read(f, 16))
            assert length >= 12 and cie and f + 8 + pc == start and span == size
            print('FDE', hex(f), hex(start), span)
            return
        if h + key < start:
            lo = mid + 1
        else:
            hi = mid
    raise ValueError(hex(start))


def code(pc, n):
    return read(pc - 0x1000, n)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for pc, size in [(0x25fbb90, 10646), (0x2317660, 106), (0x2e06970, 322), (0x25fba40, 322)]:
    frame(pc, size)
    body = code(pc, size)
    print('body', hex(pc), sha256(body).hexdigest())
    seq = list(md.disasm(body, pc))
    assert sum(i.size for i in seq) == size
    ops.update((i.address, i) for i in seq)


def rip(i):
    assert i.disp_size == 4 and any(o.type == cs.x86.X86_OP_MEM and
                                    o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)
    return i.address + i.size + i.disp


def target(i):
    assert i.operands[0].type == cs.x86.X86_OP_IMM
    return i.operands[0].imm


def walk(start, end):
    while start < end:
        i = ops[start]
        yield i
        start += i.size
    assert start == end


def check_table(data):
    assert data == b''.join(f'{j:02}'.encode() for j in range(100))


def reject(fn, arg):
    try:
        fn(arg)
    except AssertionError:
        return
    raise ValueError('control accepted')


# Compare both complete successful formatter paths, through ret inclusive.
left, right = 0x2e06970, 0x25fba40
a, b = code(left, 296), code(right, 296)
fields = set()
for pc, table in [(left, 0x616eed), (right, 0x5f1383)]:
    data = read(table, 200)
    check_table(data)
    for j in range(200):
        reject(check_table, data[:j] + bytes([data[j] ^ 1]) + data[j+1:])
    loads = [i for i in walk(pc, pc+296) if i.mnemonic == 'lea' and 'rip' in i.op_str]
    assert [rip(i) for i in loads] == [table] * 3
    for i in loads:
        off = i.address - pc + i.disp_offset
        fields.update(range(off, off+4))
    print('pairs', hex(table), sha256(data).hexdigest(), '200 rejected flips')
assert len(fields) == 12 and all(x == y or j in fields for j, (x, y) in enumerate(zip(a, b)))
print('target vs target through ret', sum(x == y for x, y in zip(a, b)), '/296 raw',
      '284/284 outside pair fields', sorted(fields))

# Prove floor(n*M/2^75) = n//10000 for every u64, including maximal remainder.
m = ops[right+0x18].operands[1].imm
shift = 64 + ops[right+0x43].operands[1].imm
excess = m * 10000 - (1 << shift)
assert 0 <= excess and excess * (2**64 - 1) < 1 << shift
assert all(((r >> 2) * 0x147b >> 17) == r // 100 for r in range(10000))
print('decimal', hex(m), shift, 'excess', excess, '10000 remainder splits')

slot, info, addend = unpack('<QQq', read(0x1639b0, 24))
assert (slot, info & 0xffffffff, addend) == (0x64df508, 6, 0)
name, = unpack('<I', read(0x340 + 24 * (info >> 32), 4))
assert read(0x3af0 + name, 7) == b'memcpy\0'
print('GLOB_DAT', hex(slot), 'memcpy')
assert rip(ops[0x25fbba7]) == 0x5f0c44
assert rip(ops[0x25fd1e8]) == 0x5f144b and read(0x5f144b, 1) == b'}'
assert target(ops[0x25fd1f4]) == 0x2317660
assert rip(ops[0x231768c]) == slot

ranges = [(0x25fbb90, 0x25fbbb7), (0x25fd1e5, 0x25fd1fe), (0x25fd36b, 0x25fd37c),
          (0x2317660, 0x23176ca), (left, left+322), (right, right+322)]
for tag, key, start, end, cold, cold_end, fmt, copy, join in [
    (40, b'MissingValidatorSetRound', 0x25fc3a0, 0x25fc468, 0x25fd9b9, 0x25fda65,
     left, 0x25fc456, 0x25fc449),
    (41, b'BlockTooManyTxs', 0x25fc814, 0x25fc8fa, 0x25fddaa, 0x25fde77,
     right, 0x25fc8cd, 0x25fc8c0),
]:
    rel, = unpack('<i', read(0x5f0c44 + tag * 4, 4))
    assert 0x5f0c44 + rel == start
    hot = list(walk(start, end))
    names = [i for i in hot if i.mnemonic == 'lea' and 'rip' in i.op_str]
    assert len(names) == 1 and read(rip(names[0]), len(key)) == key
    assert [target(i) for i in hot if i.mnemonic == 'call' and i.address != copy] == [0x25bf330, fmt]
    assert rip(ops[copy]) == slot
    branches = [i for i in hot if i.mnemonic in ('je', 'ja') and cold <= target(i) < cold_end]
    assert len(branches) == tag - 35
    for i, stop in zip(branches, [target(j) for j in branches[1:]] + [cold_end]):
        path = list(walk(target(i), stop))
        assert [target(j) for j in path if j.mnemonic == 'call'] == [0x231e050]
        assert path[-1].mnemonic == 'jmp'
        resume = join if i.mnemonic == 'ja' else i.address + i.size
        def validate(dest):
            assert dest == resume
        validate(target(path[-1]))
        reject(validate, resume + ops[resume].size)
        print(tag, hex(i.address), i.mnemonic, hex(target(i)), 'reserve ->', hex(resume),
              'skip-one control rejected')
    ranges.extend([(start, end), (cold, cold_end)])

for start, end in ranges:
    for i in walk(start, end):
        print(hex(i.address), i.mnemonic, i.op_str, hex(rip(i)) if 'rip' in i.op_str else '-')
