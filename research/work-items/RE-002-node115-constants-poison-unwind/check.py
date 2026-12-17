"""RE-002 #3909. Join #115 constants failure calls to unwind destinations."""
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda, read_sleb


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


data = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(data).hexdigest()
require(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'digest')
print('RE-002 #3909 Linux x86-64 #115', digest)
frames = eh_frame_records(data)[1]
# Pinned .rela.dyn (readelf -SW), and RX PT_LOAD VA minus offset = 0x1000.
rel = {va: dest for va, kind, dest in struct.iter_unpack('<QQq', data[0x6be8:0x6be8+0x163cc8])
       if kind == 8}


def code(pc, size):
    return data[pc-0x1000:pc-0x1000+size]


def transfer(pc, slots):
    op = code(pc, 2)
    if op == b'\xff\xd0':
        return 2, 'rax'
    if op == b'\xff\x13':
        return 2, slots[0x64f06c0]
    if op == b'\xff\x50':
        return 3, slots[0x6411220 + code(pc+2, 1)[0]]
    require(op[:1] == b'\xe8' or op == b'\xff\x15', 'call opcode')
    n = 5 if op[0] == 0xe8 else 6
    addr = pc + n + int.from_bytes(code(pc+n-4, 4), 'little', signed=True)
    return n, addr if n == 5 else slots[addr]


# call, destination, landing VA (None = no LSDA, zero = explicit no pad), action
edges = [
    (0x177408a, 0x1680c30, 0x17740cb, 0),
    (0x17740b1, 0x1680c30, 0x17740e0, 0),
    (0x17740d3, 0x1774cf0, 0x17740da, 1),
    (0x1774d31, 'rax', 0x1774d7a, 0),
    (0x1777a21, 0x1773fd0, 0, 0),
    (0x1777a3b, 0x1773fd0, 0, 0),
    (0x1775e19, 0x17771b0, 0x1775ebc, 0),
    (0x17784ae, 0x1775dd0, 0x1778557, 0),
    (0x1778698, 0x17783e0, 0x177871c, 0),
    (0x1774c10, 0x17785f0, None, 0),
    (0x1774c50, 0x5c9d1a0, None, 0),
    (0x5c87e44, 0x1774bf0, 0x5c87f3c, 0),
]


def check(blob, slots, report=False):
    # Join the Debug object passed in RCX with the destructor chosen by the LSDA.
    for pc, layout, fmt in [(0x1774072, (8, 8), 0x5ca5610), (0x1774099, (0, 1), 0x1774e40)]:
        require(code(pc, 3) == bytes.fromhex('488d0d'), 'descriptor lea')
        table = pc + 7 + int.from_bytes(code(pc+3, 4), 'little', signed=True)
        drop, size, align = struct.unpack_from('<QQQ', data, table-0x2000)
        require((size, align) == layout and slots[table+24] == fmt, 'descriptor layout')
        expected = transfer(0x17740d3, slots)[1] if size else 0
        require(slots.get(table, drop) == expected, 'descriptor drop')
        if report:
            print(f'{pc:x} RCX {table:x} drop {expected:x} size {size} align {align} fmt {fmt:x}')
    require(transfer(0x17740da, slots)[1] == 0x1680cab, 'nested diagnostic')
    for pc, target, pad, action in edges:
        n, dest = transfer(pc, slots)
        require(dest == target, f'{pc:x} target')
        f, = (f for f in frames if f['start'] <= pc and pc+n <= f['end'])
        base, lsda = f['start'], f['lsda']
        if lsda is None:
            require(pad is None, 'missing LSDA')
            row = 'no LSDA'
        else:
            table = decode_lsda(blob, lsda, 0)
            h = table['header']
            require(h['lpstart_encoding'] == 255 and h['call_site_encoding'] == 1, 'encoding')
            s, = (s for s in table['call_sites'] if s['start_offset'] <= pc-base
                  and pc+n-base <= s['start_offset'] + s['byte_length'])
            lo = base + s['start_offset']
            off = int(s['landing_pad'], 16)
            require((base+off if off else 0) == pad and s['action'] == action, f'{pc:x} landing')
            row = f"LSDA {lsda:x} [{lo:x},{lo+s['byte_length']:x}) pad {pad:x} action {action}"
            if action:
                pos = lsda + h['call_site_table_offset'] + h['call_site_table_length'] + action - 1
                filt, end = read_sleb(blob, pos)
                link, end = read_sleb(blob, end)
                require((filt, link) == (-1, 0), 'nested action')
                row += f' @{pos:x} {blob[pos:end].hex()} filter {filt} link {link}'
        if report:
            print(f"{pc:x} {code(pc,n).hex()} -> {hex(dest) if isinstance(dest,int) else dest}",
                  f"frame {base:x}..{f['end']:x}", row)


check(data, rel, True)
for slot in (0x6411290, 0x6411298, 0x64112b0, 0x64df4a0, 0x64df4c0, 0x64dffd0,
             0x64df9f0, 0x64e0918, 0x6411240, 0x64f06c0):
    print(f'RELATIVE {slot:x} -> {rel[slot]:x}')
for pc in (0x17740f9, 0x1774dbc, 0x1775ed9, 0x1778588, 0x177876a, 0x5c87f67):
    require(transfer(pc, rel)[1] == 0x63f0a50, 'resume')
    print(f'{pc:x} {code(pc,5).hex()} -> 63f0a50')
for a, b in [(0x1774011, 0x1774040), (0x1774061, 0x17740b9), (0x17740cb, 0x17740fe),
             (0x1774cf8, 0x1774d33), (0x1774d7a, 0x1774dc1), (0x1680cab, 0x1680cbf),
             (0x1774e40, 0x1774e59), (0x1775ebc, 0x1775ede), (0x1778557, 0x177858d),
             (0x177871c, 0x177876f), (0x1774bf5, 0x1774c12), (0x5c87e28, 0x5c87e4c),
             (0x5c87f3c, 0x5c87f6c), (0x5c9d1a0, 0x5c9d1bd)]:
    print(f'{a:x}', code(a, b-a).hex())
for a, n in [(0x19ea18, 48), (0x19ea48, 14), (0x3ff368, 21), (0x6411278, 64)]:
    off = a if a < 0x6411278 else a-0x2000
    print(f'{a:x}', data[off:off+n].hex())
for a, n in [(0x481fb5, 15), (0x46e9bd, 36), (0x949c9e, 46)]:
    print(f'{a:x}', data[a:a+n].decode())

# Mutate only decoded inputs after authentication, never the file.
for addr, reason in [(0x19ea2e, '177408a landing'), (0x19ea3c, '17740d3 landing'),
                     (0x19ea42, 'nested action'), (0x19ea4e, '1774d31 landing'),
                     (0x3ff374, '5c87e44 landing'), (0x6411240, '5c87e44 target'),
                     (0x6411298, 'descriptor drop'), (0x64df4c0, 'nested diagnostic')]:
    sample = bytearray(data[:0x400000])
    slots = rel.copy()
    if addr in slots:
        slots[addr] += 0x90
    else:
        sample[addr] ^= 1
    try:
        check(sample, slots)
    except ValueError as exc:
        require(str(exc) == reason, str(exc))
        print(f'rejected {addr:x}', exc)
    else:
        raise ValueError(f'accepted {addr:x}')
