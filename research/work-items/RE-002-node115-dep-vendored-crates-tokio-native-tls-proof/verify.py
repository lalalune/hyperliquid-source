"""Replay the two Hyper TLS connector drops using disjoint caller edges."""
import io
import json
import struct
from hashlib import sha256
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
root = here.parents[2]
target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
hse = here.parent / 'RE-002-i3929-harness-same-extent-census'


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def pinned(path, expected):
    data = path.read_bytes()
    check(sha256(data).hexdigest() == expected, path.name)
    return data


node = pinned(root / 'artifacts/node/115/hl-node', target)
elf = ELFFile(io.BytesIO(node))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print('node115', target)
frames = {}
for line in (root / 'work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    a, end, _, _, fde, cie, lsda, _ = line.split('\t')
    frames[int(a, 16)] = tuple(int(x or '0', 16) for x in (end, fde, cie, lsda))


def section(name, addr, length):
    sec = elf.get_section_by_name(name)
    pos = addr - sec['sh_addr']
    check(0 <= pos <= sec['sh_size'] - length, name)
    off = pos + sec['sh_offset']
    return node[off:off + length]


def body(a):
    end, f, cie, lsda = frames[a]
    c = section('.eh_frame', cie, 25)
    check(c[8:14] == b'\x01zPLR\0' and c[23:25] == b'\x1b\x1b', 'CIE encoding')
    size, back, rel, length, aug, lp = struct.unpack('<IIiIBi', section('.eh_frame', f, 21))
    check(size >= 17 and f+4-back == cie and f+8+rel == a and a+length == end
          and aug == 4 and f+17+lp == lsda, 'FDE')
    return section('.text', a, length)


def decode(a, data):
    ins = {i.address-a: i for i in md.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), 'decode')
    return ins


def edge(i):
    check(i.mnemonic in ('call', 'jmp'), 'transfer')
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    check(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, 'slot')
    return i.address+i.size+op.mem.disp

obj = json.loads((here / 'object.json').read_text())
raw = bytes.fromhex(obj['text'])
lsda = bytes.fromhex(obj['lsda'])
fde = bytes.fromhex(obj['fde'])
check(obj['frame_relocations'] == [[8, 2, 0, '.text.' + obj['symbol']],
                                  [17, 2, 0, '.gcc_except_table.' + obj['symbol']]], 'frame links')
records = json.loads(pinned(hse / 'census.json',
    'a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf'))['records']
archive = pinned(hse / 'bodies.bin',
    '01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3')
check(raw == archive[47954:48079], 'archived object')
print('HSE +47954', sha256(raw).hexdigest(), 'bytes', len(raw))

# Resolve dynamic slots independently of both code windows.
symbols = elf.get_section_by_name('.dynsym')
imports = {}
panic_slots = []
for name in ('.rela.dyn', '.rela.plt'):
    for r in elf.get_section_by_name(name).iter_relocations():
        kind = r['r_info_type']
        if kind == 8 and r['r_addend'] == 0x1680cab:
            panic_slots.append(r['r_offset'])
        if kind in (6, 7):
            imports[kind, symbols.get_symbol(r['r_info_sym']).name] = r['r_offset']
panic, = panic_slots
close = imports[6, 'close']
unwind, = [i.address for i in md.disasm(elf.get_section_by_name('.plt').data(),
                                      elf.get_section_by_name('.plt')['sh_addr'])
           if i.mnemonic == 'jmp' and edge(i) == imports[7, '_Unwind_Resume']]
print('close GOT', hex(close), 'resume PLT', hex(unwind), 'panic GOT', hex(panic))

# Offsets are instruction starts in disjoint Hyper poll and drop callers.
def peers(poll, outer, positions):
    p = decode(poll, body(poll))
    q = decode(outer, body(outer))
    tcp, fd, reg, h1, d1, fd2, reg2, h2, d2, resume, abort = [
        edge(p[k]) for k in positions]
    check(fd == fd2 == close and reg == reg2 and h1 == h2 and d1 == d2 == edge(q[37])
          and resume == unwind and abort == panic, 'caller consensus')
    check(q[11].op_str.endswith('[rdi + 0x39]') and q[24].op_str == 'eax, 4'
          and q[27].mnemonic == 'jne' and q[33].op_str == 'rdi, [rbx + 0x40]', 'outer variant')
    check(all(x in frames for x in (h1, tcp, reg, d1)), 'helper starts')
    print('poll', hex(poll), 'outer', hex(outer), 'connect', hex(d1),
          'handshake', hex(h1), 'PollEvented', hex(tcp), 'Registration', hex(reg))
    return d1, (h1, tcp, close, reg, close, reg, unwind, panic)


jobs = [
    peers(0x15d09e0, 0x15dbe70, (939,955,964,1888,1912,2529,2542,2715,2739,2804,2809)),
    peers(0x16d82c0, 0x16dc0f0, (840,856,865,1276,1304,1744,1753,1898,1932,2054,2059))
]
check([a for a, _ in jobs] == [0x15da450, 0x16db1b0], 'consumer addresses')
roles = ('tokio_native_tls..handshake', 'PollEvented', 'close', 'registration..Registration',
         'close', 'registration..Registration', '_Unwind_Resume', 'panic_in_cleanup')


def project(a, targets, relocs):
    # Compute an expected byte stream from ET_REL fragments and symbol values.
    parts = []
    last = 0
    for (off, kind, add, sym), dst, role in zip(relocs, targets, roles, strict=True):
        check(role in sym and kind == (9 if role in ('close','panic_in_cleanup') else 4)
              and add == -4 and raw[off:off+4] == bytes(4), 'relocation contract')
        parts.extend((raw[last:off], struct.pack('<i', dst+add-(a+off))))
        last = off+4
    return b''.join(parts) + raw[last:]


def differences(left, right):
    return [k for k, (x,y) in enumerate(zip(left, right, strict=True)) if x != y]


def exception_paths(data):
    # This small call-site table has only single-byte ULEBs.
    check(data[:5] == bytes.fromhex('ff9b190114') and max(data[5:25]) < 128, 'LSDA header')
    rows = list(struct.iter_unpack('4B', data[5:25]))
    check(rows == [(0,36,0,0),(36,8,86,0),(44,59,0,0),(103,8,119,1),(111,14,0,0)],
          'landing pads')
    check(data[25:] == bytes.fromhex('7f000000000000'), 'action table')


for idx, (a, targets) in enumerate(jobs):
    rec, = [r for r in records if r['start'] == a]
    relocs = obj['relocations']
    check(rec['source_symbol'] == obj['symbol'] and rec['source_offset'] == 47954 and
          [(r['offset'],r['kind'],r['addend']) for r in rec['relocations']] ==
          [tuple(r[:3]) for r in relocs], 'census')
    expected = project(a, targets, relocs)
    swapped = project(a, jobs[1-idx][1], relocs)
    actual = body(a)
    ins = decode(a, actual)
    check([(k, i.operands[0].imm-a) for k,i in ins.items() if i.mnemonic in ('je','jne')]
          == [(13,36),(18,78),(53,66),(95,103)], 'conditional CFG')
    check([edge(ins[k]) for k in (31,39,57,73,97,106,114,119)] == list(targets), 'edges')
    diff = differences(raw, actual)
    check(len(diff) == 125-rec['raw_equal_bytes'] and actual == expected, 'placement')
    wrong = differences(swapped, actual)
    check(wrong and set(wrong) <= {o+j for o in (32,40,74,107) for j in range(4)}, 'swap')
    print(hex(a), 'raw differences', *diff)
    print('linked 125/125', sha256(expected).hexdigest(), 'swapped differences', *wrong)
    _, f, _, lp = frames[a]
    frame = section('.eh_frame', f, len(fde))
    check(len(fde) == 72 and frame[:4] == fde[:4] and frame[12:17] == fde[12:17]
          and frame[21:] == fde[21:], 'CFI')
    table = section('.gcc_except_table', lp, len(lsda))
    exception_paths(table)
    check(table == lsda, 'LSDA')
    print('FDE', hex(f), 'raw differences', *differences(fde,frame),
          'CFI 51/51 LSDA', hex(lp), '32/32', table.hex())

bad = bytearray(table)
bad[11] ^= 1
try:
    exception_paths(bad)
except ValueError as exc:
    check(str(exc) == 'landing pads', 'wrong rejection')
    print('PASS corrupt second call-site landing pad +86 -> +87 rejected')
else:
    raise ValueError('corrupt LSDA accepted')
