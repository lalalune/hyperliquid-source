"""Static ELF VA evidence, CPython 3.12 and Capstone 5.0.7, Intel syntax."""
from hashlib import sha256
from mmap import mmap, ACCESS_READ
from pathlib import Path
from struct import unpack_from
import capstone

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
USD, NONCE = 0x5afcc70, 0x5afd6b0
HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
# Selected instruction starts, checked by decoding from each FDE start.
SITES = {
    0x536bf30: '536bf4c 536bf85 536bf91 536bf96 536bfd4 536bfda 536bfed 536bff1 536bffd 536c002 536c005',
    0x5364df0: '5364e01 5364e04 5364e25 5364e2c 5364e34 5364e7d 5364f38 5364f3f 5364f47 5364f59 5364f5e 5364f96',
    0x5099250: '5099259 509925f 5099300 5099304 5099308 509930c 5099325 509932b 5099330 509935c 5099364',
    0x5027500: '5027511 5027520 50275f0 50275f6 5027600 502760a 502760d 5027635 5027639 502763e 5027642 5027645 5027663 5027800 502780a 502780d',
    0x507d670: '507d67b 507d681 507d68c 507d6c0',
    0x506b0f0: '506b0fb 506b101 506b139 506b13f',
    0x4e1c140: '4e1c145 4e1c150 4e1c16a 4e1c17b 4e1c18d',
    0x5b56530: '5b56539 5b56549 5b5654c 5b56550 5b56554 5b5656b 5b565f6',
    0x50fc010: '50fc016 50fc01d 50fc032 50fc079 50fc0f5 50fc113',
    0x4dfe400: '4dfe406 4dfe40d 4dfe422 4dfe469 4dfe4e5 4dfe503',
}
for base in (USD, NONCE):
    SITES[base] = ' '.join(f'{base + d:x}' for d in (
        0xb, 0x19, 0x1c, 0x22, 0x26, 0x3b, 0x49, 0x4e, 0x58, 0x5d,
        0x6c, 0x90, 0xb5, 0xba, 0xbf, 0xc2, 0xcc, 0xd1, 0xdb, 0xe0,
        0xe3, 0xfc, 0x101, 0x104, 0x108))
LITERALS = {0x536bf85: 3, 0x536bff1: 3, 0x5364e25: 1, 0x5364f38: 1,
            USD+78: 4, USD+209: 3, NONCE+78: 1, NONCE+209: 1}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def extent(b, start):
    # #115 .eh_frame_hdr, data-relative sdata4 pairs. Check the actual
    # PC-relative sdata4 FDE and CIE, never use the next start as an end.
    h = 0xb9ea40
    require(b[h:h+4] == bytes.fromhex('011b033b'), 'header')
    lo, hi = 0, unpack_from('<I', b, h+8)[0]
    while lo < hi:
        mid = (lo+hi)//2
        pc, off = unpack_from('<ii', b, h+12+8*mid)
        if h+pc < start:
            lo = mid+1
        elif h+pc > start:
            hi = mid
        else:
            f = h+off
            size, back, delta, length = unpack_from('<IIiI', b, f)
            c = f+4-back
            require(b[c+4:c+17] == bytes.fromhex('00000000017a5200017810011b'),
                    (hex(start), 'CIE', b[c+4:c+24].hex()))
            require(size >= 12 and f+8+delta == start and 0 < length < 2048, 'FDE')
            return length
    raise ValueError(hex(start))


def trace(b, edits=None):
    edits = edits or {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lines = []
    for start, sites in SITES.items():
        n = extent(b, start)
        code = bytearray(b[start-4096:start-4096+n])
        for va, change in edits.items():
            if start <= va < start+n:
                code[va-start] ^= change
        ops = {i.address: i for i in md.disasm(code, start)}
        require(sum(i.size for i in ops.values()) == n, 'decode')
        lines.append(f'FDE {start:#x} +{n} {sha256(code).hexdigest()}')
        for va in map(lambda s: int(s, 16), sites.split()):
            i = ops[va]
            suffix = ''
            if i.mnemonic == 'lea' and 'rip' in i.op_str:
                addr = va+i.size+unpack_from('<i', i.bytes, i.size-4)[0]
                data = b[addr:addr+LITERALS.get(va, 200)]
                if va not in LITERALS:
                    require(data == b''.join(b'%02d' % j for j in range(100)), 'digits')
                    data = b'00..99'
                suffix = f' -> {addr:#x} {data!r}'
            lines.append(f'{va:#x} {i.mnemonic} {i.op_str}{suffix}')
    return lines


def compare(b):
    for index, start in enumerate((USD, NONCE)):
        n = extent(b, start)
        require(n == 402, 'leaf size')
        target = b[start-4096:start-4096+n]
        for label, path, pos, expected in (
            ('original', 'RE-001-node115-unit-sweep/bodies.bin', 46100, 355),
            ('placed', 'RE-001-i3917-bridge-row-placement/placed.bin', 0, 402)):
            with (WORK/path).open('rb') as source:
                source.seek(pos+index*n)
                raw = source.read(n)
            diff = [i for i, (x, y) in enumerate(zip(raw, target, strict=True)) if x != y]
            require(n-len(diff) == expected, label)
            yield f'{start:#x} {label} {sha256(raw).hexdigest()} {expected}/{n} unequal={diff}'


def main():
    with open('artifacts/node/115/hl-node', 'rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as b:
        require(sha256(b).hexdigest() == DIGEST, 'target')
        lines = ['RE-006-i3917-115-5afcc70 ' + DIGEST, *compare(b)]
        facts = trace(b)
        lines.extend(facts)
        for va, mask, site in ((0x5364f61, 8, 0x5364f5e), (0x5027638, 0x20, 0x5027635),
                               (NONCE+212, 1, NONCE+209), (USD+228, 1, USD+227)):
            changed = trace(b, {va: mask})
            delta = [y for x, y in zip(facts, changed, strict=True)
                     if x != y and not x.startswith('FDE')]
            require(len(delta) == 1 and delta[0].startswith(f'{site:#x} '), 'control')
            lines.append(f'rejected xor {va:#x} {mask:#x} -> {delta[0]}')
        report = '\n'.join(lines)+'\n'
        print(report, end='')
        require(report.encode() == (HERE/'offline.log').read_bytes(), 'transcript mismatch')


if __name__ == '__main__':
    main()
