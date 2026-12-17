"""Census of signal-handler installation in node #115.

Static reads only. Slot references are found by testing every byte position as
a rip-relative displacement, so no disassembler or instruction boundary is
assumed. Candidates are then compared with the decoded sites listed below.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT = (0x1419300, 0x1418300, 0x4fd7700)  # VA, file offset, size
SIGACTION, SIGNAL = 0x64ec510, 0x64ec808
REGISTER, WITH_HANDLE = 0x5cdbf20, 0x5cde710

# call site -> (slot, signal number or None when it comes from an argument)
SITES = {
    0x5c87366: (SIGNAL, 13), 0x5c99bcc: (SIGNAL, 13),
    0x5c99d1b: (SIGACTION, 11), 0x5c99d83: (SIGACTION, 11),
    0x5c99d97: (SIGACTION, 7), 0x5c99dfd: (SIGACTION, 7),
    0x5ca432f: (SIGACTION, None),                      # stack-guard handler reset
    0x5cdc418: (SIGACTION, None), 0x5cdc6e2: (SIGACTION, None),  # REGISTER body
}
# site of `mov $n,%edi` -> n, for the sites with a constant
NUMBERS = {0x5c8735f: 13, 0x5c99bc7: 13, 0x5c99d14: 11, 0x5c99d7c: 11,
           0x5c99d90: 7, 0x5c99df6: 7}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def raw(data, va, size):
    start = va - TEXT[0] + TEXT[1]
    return data[start:start + size]


def slot_references(data, slots):
    """Every text position whose rel32, read as a displacement, names a slot.

    The end of the displacement is the end of the instruction for call, jmp,
    mov and lea, the only forms that can fetch a function pointer from a slot.
    """
    base, offset, size = TEXT
    text = data[offset:offset + size]
    found = set()
    for slot in slots:
        # Within one 64 KiB block the displacement's top half takes two values.
        # Find those two bytes first, then test the complete displacement.
        for start in range(0, size, 0x10000):
            stop = min(start + 0x10000, size)
            first = slot - (base + stop + 4)
            for top in {first >> 16, (slot - (base + start + 4)) >> 16}:
                key = struct.pack('<h', top)
                at = text.find(key, start + 2, stop + 2)
                while at >= 0:
                    if at + 2 <= size and base + at + 2 + struct.unpack_from('<i', text, at - 2)[0] == slot:
                        found.add((base + at - 2, slot))
                    at = text.find(key, at + 1, stop + 2)
    return found


def direct_callers(data, destination):
    base, offset, size = TEXT
    text = data[offset:offset + size]
    found = set()
    for opcode in (b'\xe8', b'\xe9'):
        at = text.find(opcode)
        while at >= 0:
            if at + 5 <= size and base + at + 5 + struct.unpack_from('<i', text, at + 1)[0] == destination:
                found.add(base + at)
            at = text.find(opcode, at + 1)
    return found


def relocations(data):
    """All RELA rows, from .rela.dyn and .rela.plt."""
    shoff, = struct.unpack_from('<Q', data, 0x28)
    entsize, count = struct.unpack_from('<HH', data, 0x3a)
    for index in range(count):
        row = shoff + index * entsize
        kind, = struct.unpack_from('<I', data, row + 4)
        if kind == 4:
            start, size = struct.unpack_from('<QQ', data, row + 0x18)
            yield from struct.iter_unpack('<QQq', data[start:start + size])


def check_sites(data):
    for site, (slot, _) in SITES.items():
        code = raw(data, site, 6)
        require(code[:2] == b'\xff\x15', f'call changed at {site:#x}')
        require(site + 6 + struct.unpack_from('<i', code, 2)[0] == slot, f'slot changed at {site:#x}')
    for site, number in NUMBERS.items():
        require(raw(data, site, 5) == b'\xbf' + struct.pack('<I', number), f'number changed at {site:#x}')
    # The sole caller of the Tokio entry loads SIGCHLD.
    require(raw(data, 0x5cee6f1, 5) == b'\xbe' + struct.pack('<I', 17), 'Tokio signal number changed')


def census(data):
    check_sites(data)
    references = slot_references(data, (SIGACTION, SIGNAL))
    require({(va - 2, slot) for va, slot in references} == {(s, v[0]) for s, v in SITES.items()},
            f'unlisted slot reference: {sorted(hex(va) for va, _ in references)}')
    require(direct_callers(data, REGISTER) == {0x5cdf48c, 0x5cdf65c}, 'register callers changed')
    require(direct_callers(data, WITH_HANDLE) == {0x5cee6f9}, 'Tokio entry callers changed')

    rows = list(relocations(data))
    pointers = [row for row in rows if row[1] & 0xffffffff == 8]
    for entry in (REGISTER, WITH_HANDLE):
        require(not [r for r in pointers if r[2] == entry], f'{entry:#x} has a data pointer')
    # Both register callers are Once closures; only their vtables name them.
    closures = {hex(entry): sorted(hex(r[0]) for r in pointers if r[2] == entry)
                for entry in (0x5cdf460, 0x5cdf630)}
    extents = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
    require(extents[REGISTER] == 0x5cdcd94 and extents[WITH_HANDLE] == 0x5cde8b0
            and extents[0x5cee650] == 0x5cee8f7, 'function extent changed')
    return closures


def main():
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'different target')
    closures = census(data)
    print(f'target {SHA}')
    print(f'{len(SITES)} references to the sigaction and signal slots, all listed')
    for site, (slot, number) in sorted(SITES.items()):
        print(f'  {site:#x} {"sigaction" if slot == SIGACTION else "signal"} {number or "from argument"}')
    print(f'register {REGISTER:#x} <- closures {closures}')
    print(f'tokio entry {WITH_HANDLE:#x} <- 0x5cee6f9 with signal 17 (SIGCHLD)')

    controls = [0x5c87368, 0x5c99d15, 0x5cdc41a, 0x5cee6f2, 0x5c99d90]
    for va in controls:
        changed = bytearray(data)
        changed[va - TEXT[0] + TEXT[1]] ^= 1
        try:
            check_sites(changed)
        except ValueError:
            continue
        raise SystemExit(f'corruption accepted at {va:#x}')
    # An added `call *sigaction` in padding must show up in the census.
    changed = bytearray(data)
    extra = 0x5cdf45a
    require(raw(data, extra, 6) == b'\xcc' * 6, 'control padding changed')
    start = extra - TEXT[0] + TEXT[1]
    changed[start:start + 6] = b'\xff\x15' + struct.pack('<i', SIGACTION - extra - 6)
    require(len(slot_references(changed, (SIGACTION, SIGNAL))) == len(SITES) + 1,
            'added reference not found')
    print(f'{len(controls) + 1}/{len(controls) + 1} controls detected')


if __name__ == '__main__':
    sys.exit(main())
