"""Check the variant-specific signer paths in the same Linux x86-64 #115 objects."""
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items/RE-005-i3912-registration-profile')
sys.path.insert(0, str(BASE))
import ipv4

c = ipv4.c
address = ipv4.g.address
require = c.require
PARENT, IP, STRING = 0x5384ee0, 0x5270950, 0x526f720
BOOL, OPTIONAL, UINT, SIGNER = 0x526e320, 0x5271e30, 0x526ea50, 0x526e7f0
KEYS = {0x9246fe: 'node_ip', 0x45a108: 'name', 0x924705: 'description',
        0x459698: 'unjailed', 0x924710: 'disable_delegations',
        0x924723: 'commission_bps', 0x924731: 'signer'}
PATHS = {
    PARENT: [0x9246fe, IP, 0x45a108, STRING, 0x924705, STRING, 0x459698, BOOL,
             0x924710, OPTIONAL, 0x924723, UINT, 0x924731, SIGNER, c.PROFILE,
             0x459698, BOOL, ipv4.g.UINT] + [c.RESERVE]*14,
    IP: [c.TEXT, ipv4.g.IP, c.RESERVE],
    STRING: [c.TEXT, c.TEXT, c.RESERVE],
    UINT: [c.TEXT, ipv4.g.UINT, c.RESERVE],
    SIGNER: [c.TEXT, address.SLOT, c.TEXT, c.RESERVE],
}
c.FIELDS.update(PATHS)


def parent(fs):
    name, = [n for n in fs if 'CValidatorAction$GT$9serialize' in n]
    return name


def check(folder, im, rel):
    fs = c.extract(folder)
    profile, data = c.measure(im, fs, address=True, boolean=True)
    require(data == (BASE/'bodies.bin').read_bytes(), 'registration and signer')
    # Recheck the previous hex, growth and IPv4 dependency paths in these objects.
    _, raw = ipv4.collect(im, rel, folder)
    require(raw == (BASE/'ipv4.bin').read_bytes(), 'IPv4')
    names = {e['destination']: e['symbol'] for row in profile for e in row['edges'] if 'symbol' in e}
    names.update(c.select(fs))
    names[PARENT] = parent(fs)
    digits, = {v for m, (k, v) in fs[names[address.ADDRESS]][2] if m['kind'] == 9}
    require('to_hex_raw' in digits and rel[address.SLOT] == address.HEX, 'shared hex')
    names[address.SLOT] = digits
    bodies = bytearray()
    for va, destinations in PATHS.items():
        name = names[va]
        path, body, refs = fs[name]
        masks = [m for m, _ in refs]
        target = im.body(va)
        require(len(body) == im.ends[va]-va, 'FDE')
        stats = c.compare(body, target, masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        with path.open('rb') as fh:
            require([m for m, _ in c.operands(ELFFile(fh), name)] == masks, 'STT_FUNC')
        print(hex(va), hex(im.ends[va]), len(body), 'raw', stats['raw_equal_bytes'],
              'fixed', stats['non_relocation_bytes'], 'fields', len(masks), c.digest(body))
        for (m, (kind, value)), dest in zip(refs, destinations, strict=True):
            off = m['offset']
            rk = 2 if dest in KEYS else 9 if dest == address.SLOT else 4
            require(m == dict(offset=off, kind=rk, width=4, addend=-4) and
                    body[off:off+4] == bytes(4) and im.operand(va, off) == dest, 'operand')
            if rk == 2:
                key = KEYS[dest].encode()
                require(kind == 'bytes' and bytes.fromhex(value) == key == im.at(dest, len(key)), 'key')
            else:
                if dest not in names:
                    require(dest in (IP, STRING, BOOL, OPTIONAL, UINT, SIGNER) and
                            'SerializeStructVariant$GT$15serialize_field' in value, 'variant field')
                    names[dest] = value
                op = b'\xe8' if rk == 4 else b'\xff\x15'
                require(kind == 'symbol' and value == names[dest] and value in fs and
                        body[off-len(op):off] == op, 'shared callee')
            print(off, rk, hex(dest), KEYS.get(dest, value))
        c.mutate(im, dict(start=va, relocations=masks), body)
        c.frame.unwind(im, path, name, va)
        bodies.extend(body)
    require(len(set(names[d] for d in (IP, STRING, BOOL, OPTIONAL, UINT, SIGNER))) == 6, 'fields')
    for va, sizes in [(BOOL, (157, 160)), (OPTIONAL, (210, 222))]:
        body = fs[names[va]][1]
        require((len(body), len(im.body(va))) == sizes, 'boolean control')
        print('unmatched', hex(va), *sizes, c.digest(body))
    return bytes(bodies)


def main():
    first, second, wrapped, opaque, forced = map(Path, sys.argv[1:])
    require(len({p.resolve() for p in (first, second, wrapped, opaque, forced)}) == 5, 'builds')
    im = c.R.Image(c.R.NODE.read_bytes())
    rel = ipv4.g.dynamic()
    print('Linux x86-64 node #115', c.R.SHA)
    raw = check(first, im, rel)
    require(check(second, im, rel) == raw, 'repeat')
    fs = c.extract(wrapped)
    _, body, refs = fs[parent(fs)]
    name, = [n for m, (k, n) in refs if m['offset'] == 474 and k == 'symbol']
    require(body == raw[:1579] and len(fs[name][1]) == 189 and
            any('serialize_newtype_struct' in s for _, (_, s) in fs[name][2]), 'wrapped signer')
    print('CSigner leaves parent identical but yields 189 vs 228', c.digest(fs[name][1]))
    for folder, label, size in [(opaque, 'opaque', 1572), (forced, 'forced bool', 1698)]:
        fs = c.extract(folder)
        body = fs[parent(fs)][1]
        require(len(body) == size, label)
        print(label, size, 'vs 1579', c.digest(body))
    print('same-build parent and four fields', len(raw), c.digest(raw))


if __name__ == '__main__':
    main()
