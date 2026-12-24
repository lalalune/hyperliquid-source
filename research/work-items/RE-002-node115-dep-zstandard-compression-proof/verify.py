"""Offline #115 RocksDB blob compression lifetime proof. No target execution."""
import hashlib
import json
import struct
from pathlib import Path
from io import BytesIO


from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HOT, COLD = 0x5e21b00, 0x5e21ac0
HERE = Path(__file__).resolve().parent
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def uleb(n):
    return bytes([(n & 127) | 128]) + uleb(n >> 7) if n >= 128 else bytes([n])


def encode(body, protected):
    # Inclusive first and last call ordinals, landing instruction or None.
    calls = [i for i in body if i.mnemonic == 'call']
    base = body[0].address
    data = bytearray()
    for first, last, pad in protected:
        a, b = calls[first], calls[last]
        offset = pad.address - base if pad else 0
        data += uleb(a.address - base) + uleb(b.address + b.size - a.address)
        data += uleb(offset) + uleb(0)
        print(f'{a.address:x}..{b.address+b.size:x} pad={base+offset if pad else 0:x}')
    return bytes.fromhex('ffff01') + uleb(len(data)) + data


def routes(raw, base, calls):
    """Map return PC minus one through the actual ULEB call-site table."""
    stream = BytesIO(raw)

    def number():
        value = 0
        for shift in range(0, 64, 7):
            byte = stream.read(1)
            require(byte, 'truncated ULEB')
            value |= (byte[0] & 127) << shift
            if byte[0] < 128:
                return value
        raise ValueError('oversize ULEB')

    require(stream.read(3) == bytes.fromhex('ffff01'), 'encoding')
    require(number() == len(raw) - stream.tell(), 'table length')
    result = {}
    end = 0
    while stream.tell() < len(raw):
        start, size, pad, action = (number() for _ in range(4))
        require(start >= end and size and not action, 'range')
        end = start + size
        for call in calls:
            if start <= call.address + call.size - 1 - base < end:
                result[call.address] = base + pad if pad else 0
    return result


def verify(f):
    require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'digest')
    print('node115', SHA)
    elf = ELFFile(f)

    def read(va, n):
        f.seek(next(elf.address_offsets(va, n)))
        data = f.read(n)
        require(len(data) == n, 'short read')
        return data

    def relative(va):
        return va + struct.unpack('<i', read(va, 4))[0]

    def dynamic(slot, section):
        rel = elf.get_section_by_name(section)
        symbols = elf.get_section(rel['sh_link'])
        raw = rel.data()
        for addr, info, addend in struct.iter_unpack('<QQq', raw):
            if addr == slot:
                require(addend == 0 and info & 0xffffffff == (7 if section == '.rela.plt' else 1),
                        'relocation kind')
                return symbols.get_symbol(info >> 32).name
        raise ValueError('missing relocation')

    def frame(pc, size, fde):
        length, back, delta, span, aug = struct.unpack('<IIiIB', read(fde, 17))
        cie = fde + 4 - back
        require(length >= 17 and aug == 4 and fde + 8 + delta == pc and span == size, 'FDE')
        require(read(cie + 4, 15) == bytes.fromhex('00000000017a504c5200017810079b')
                and read(cie + 23, 2) == b'\x1b\x1b', 'CIE')
        require(dynamic(relative(cie + 19), '.rela.dyn') == '__gxx_personality_v0', 'personality')
        lsda = relative(fde + 17)
        print(f'fde={fde:x} pc={pc:x}+{size} cie={cie:x} lsda={lsda:x}')
        return lsda

    rows = {}
    for part in ('01', '02'):
        file = Path(f'research/byte-windows/dep-native-libraries-{part}.json')
        rows.update({w['start']: w for w in json.loads(file.read_bytes())['windows']})

    def replay(pc, label):
        w = rows[pc]
        s = w['source']
        require(label in w['label'] and w['target'] == 'node115', label)
        with open(s['path'], 'rb') as src:
            src.seek(s['offset'])
            raw = src.read(w['end'] - pc)
        require(hashlib.sha256(raw).hexdigest() == s['body_sha256'], 'source')
        actual = read(pc, w['end'] - pc)
        diff = sum(a != b for a, b in zip(raw, actual)) + abs(len(raw) - len(actual))
        print(f'{pc:x} {label} bytes={len(raw)} raw_diff={diff}')
        require(not diff, label)
        return raw

    def body(pc):
        raw = replay(pc, 'CompressBlobIfNeeded')
        ins = list(md.disasm(raw, pc))
        require(sum(i.size for i in ins) == len(raw), 'decode')
        return ins

    hot, cold = body(HOT), body(COLD)
    h = frame(HOT, sum(i.size for i in hot), 0x13e28ec)
    c = frame(COLD, sum(i.size for i in cold), 0x13e292c)
    code = {i.address: i for i in hot + cold}

    def edge(i, op):
        require(i.mnemonic == op and i.operands[0].type == 2, 'direct ' + op)
        return i.operands[0].imm

    def seq(pc, *ops):
        for op in ops:
            i = code[pc]
            require((i.mnemonic + ' ' + i.op_str).strip() == op, f'{pc:x} {i.op_str}')
            pc += i.size
        return code[pc]

    def imported(i, name):
        plt = edge(i, 'call')
        j = next(md.disasm(read(plt, 16), plt))
        require(j.mnemonic == 'jmp' and j.op_str.startswith('qword ptr [rip'), 'plt')
        require(dynamic(plt + j.size + j.disp, '.rela.plt') == name, name)

    helpers = {}
    for pc, label in [(0x5e21e10, 'ZSTD_createCCtx'), (0x5e22423, 'ZSTD_compressBound'),
                      (0x5e22471, 'ZSTD_compress_usingCDict'), (0x5e224ac, 'ZSTD_compress_usingDict'),
                      (0x5e21dff, 'ZSTD_freeCCtx'), (0x5e2215d, 'StopWatchD2Ev'),
                      (0x5e21dee, 'StatusC2E')]:
        dest = edge(code[pc], 'call')
        replay(dest, label)
        helpers[label] = dest
    seq(0x5e21e1a, 'mov r14, rax')
    for pc, tag in [(0x5e21b86, '7'), (0x5e21b93, '0x40')]:
        require(edge(seq(pc, 'cmp r15b, ' + tag), 'je') == 0x5e21e10, 'create gate')
    seq(0x5e21b90, 'xor r14d, r14d')
    # No other assignment to the context before cleanup (excluding the epilogue).
    writes = [i.address for i in hot if any(i.reg_name(r) in ('r14','r14d','r14w','r14b')
                                            for r in i.regs_access()[1])]
    require(writes == [0x5e21b70, 0x5e21b90, 0x5e21e1a], 'context lifetime')
    seq(0x5e22467, 'mov rdi, r14')
    seq(0x5e22492, 'mov rdi, r14')
    require(edge(seq(0x5e22455, 'test r9, r9'), 'je') == 0x5e22485, 'missing CDict')
    require(edge(seq(0x5e22476, 'test rax, rax'), 'jne') == 0x5e224bc, 'CDict success')
    seq(0x5e2247b, 'mov rax, qword ptr [rbp - 0x118]', 'mov rsi, qword ptr [rax]')
    require(edge(seq(0x5e224b1, 'pop rdx', 'pop rcx', 'test rax, rax'), 'je') == 0x5e21d90,
            'Dict zero')
    require(edge(code[0x5e224ce], 'jmp') == 0x5e22156 and
            edge(code[0x5e2218d], 'jmp') == 0x5e21df3, 'success cleanup')
    watch = helpers['StopWatchD2Ev']
    require(edge(code[0x5e21da4], 'call') == watch, 'zero cleanup')
    require(edge(seq(COLD, 'lea rdi, [rbp - 0x110]'), 'call') == watch, 'cold cleanup')
    for pc in (0x5e21df3, COLD + 12):
        branch = seq(pc, 'test r14, r14')
        free = seq(branch.address + branch.size, 'mov rdi, r14')
        require(edge(free, 'call') == helpers['ZSTD_freeCCtx'], 'context release')
        after = free.address + free.size
        require(edge(branch, 'je') == (after if pc < HOT else edge(code[after], 'jmp')), 'skip free')
    imported(seq(0x5e21ae8, 'mov rdi, rbx'), '_Unwind_Resume')
    imported(code[0x5e21af0], '__stack_chk_fail')
    require(edge(code[0x5e21ae6], 'jne') == 0x5e21af0, 'guard')
    pads = [i for i in hot if i.mnemonic == 'endbr64' and i.address != HOT]
    require(len(pads) == 2, 'two pads')
    short, full = pads
    for pad, dest in [(short, COLD + 12), (full, COLD)]:
        require(edge(seq(pad.address, 'endbr64', 'mov rbx, rax'), 'jmp') == dest, 'pad route')

    # Derive all variable-length fields from linked source instruction boundaries.
    calls = [i for i in hot if i.mnemonic == 'call']
    print('hot calls', len(calls))
    expected = encode(hot, [(0, 3, short), (5, 5, None), (9, 45, full),
                            (46, 47, short), (48, -1, full)])
    tail = encode(cold, [(2, 2, None)])
    require(h + len(expected) == c, 'adjacent tables')
    actual = read(h, len(expected) + len(tail))
    print('LSDA', actual.hex())
    def check_routes(data):
        paths = routes(data[:len(expected)], HOT, calls)
        for call in (0x5e22423, 0x5e2243c, 0x5e22471, 0x5e224ac, 0x5e224c9):
            require(paths[call] == full.address, 'missing StopWatch cleanup')
        require(paths[0x5e21dee] == short.address and paths[0x5e21e10] == 0,
                'status or create route')
        require(0x5e21dff not in paths, 'hot free covered')
        cleanup = routes(data[len(expected):], COLD, [i for i in cold if i.mnemonic == 'call'])
        require(cleanup == {0x5e21aeb: 0}, 'resume route')
        require(data == expected + tail, 'LSDA mismatch')
        print('hot calls covered', len(paths), 'full', list(paths.values()).count(full.address),
              'short', list(paths.values()).count(short.address), 'no pad', list(paths.values()).count(0))

    check_routes(actual)
    # Substitute another genuine, instruction-aligned cleanup destination.
    bad = actual[:-len(tail)-3] + uleb(short.address-HOT) + actual[-len(tail)-1:]
    require(len(bad) == len(actual), 'control size')
    try:
        check_routes(bad)
    except ValueError as exc:
        require(str(exc) == 'missing StopWatch cleanup', 'control failure reason')
    else:
        raise ValueError('accepted wrong pad')
    print('same-width wrong pad rejected', uleb(full.address-HOT).hex(), '->',
          uleb(short.address-HOT).hex())


if __name__ == '__main__':
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        verify(stream)
