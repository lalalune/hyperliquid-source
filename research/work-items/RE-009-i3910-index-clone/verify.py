"""RE-009 / #3910. Rebuild all 13 ArchiveIndex::clone fields and its unwind record.

Input from the first-party clone is strictly the unplaced Rust object. The
prediction phase sees neither the node clone body nor its .eh_frame entry.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from extract import CLONE, DROP, READERS, digest, one, require, word

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import unwind_index

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = ROOT / 'research/work-items/RE-009-node115-archive-index-clone'
START = 0x232ae70
SIZE = 507
SOURCES = {
    '_rjem_malloc': 'node115-native-w3-tls-0315',
    '_rjem_sdallocx': 'node115-native-w3-tls-0320',
    'alloc7raw_vec12handle_error': 'node115-std-141e264',
    'core9panicking16panic_in_cleanup': 'node115-std-1680cab',
    '9drop_slow': 'node115-sysroot-storage-native-1697b60',
    'rust_eh_personality': 'node115-std-5cad7b0',
}


def anchors():
    names = set(SOURCES.values())
    rows = {}
    for shard in ('dep-native-libraries-02', 'dep-rust-alloc-01', 'dep-rust-core-01', 'dep-rust-std'):
        path = ROOT / 'research/byte-windows' / (shard + '.json')
        for w in json.loads(path.read_bytes())['windows']:
            if w['id'] in names and w['target'] == 'node115':
                require(w['id'] not in rows, 'duplicate symbol')
                rows[w['id']] = w
    require(rows.keys() == names, 'missing disjoint callees')
    return rows


def spans(body, refs):
    """Require each relocation to be the complete operand of an E8 or RIP transfer."""
    i = 0
    for j, kind, addend, sym in refs:
        require(i <= j <= len(body) - 4 and body[j:j+4] == bytes(4) and addend == -4, sym)
        require((kind == 4 and body[j-1] == 0xe8)
                or (kind == 9 and body[j-2:j] in (b'\xff\x15', b'\xff\x25')), sym)
        yield re.escape(body[i:j])
        i = j + 4
    yield re.escape(body[i:])


def relocate(raw, refs, addr, symbols):
    out = bytearray(raw)
    for off, _, addend, sym in refs:
        struct.pack_into('<i', out, off, symbols[sym] + addend - (addr + off))
    return bytes(out)


class Image:
    def __init__(self, data, sections, entries):
        self.data, self.s, self.entries = data, sections, entries

    def read(self, section, va=None, n=None):
        s = self.s[section]
        lo = 0 if va is None else va - s['address']
        size = s['size'] if n is None else n
        require(0 <= lo <= lo + size <= s['size'], (section, va, n))
        at = s['offset'] + lo
        return self.data[at:at+size]

    def positions(self, name, pattern):
        return [self.s[name]['address'] + m.start() for m in
                re.finditer(pattern, self.read(name), re.DOTALL)]

    def frame(self, va):
        a = self.entries[va]
        return self.read('.eh_frame', a, 4 + word(self.read('.eh_frame', a, 4), 0))

    def detached(self, fill):
        keep = bytearray(self.data)
        for k, address, n in (('.text', START, SIZE), ('.eh_frame', self.entries[START], 76)):
            i = self.s[k]['offset'] + address - self.s[k]['address']
            keep[i:i+n] = bytes([fill]) * n
        return Image(bytes(keep), self.s, self.entries)


def bindings(image, rows):
    """Resolve dynamic slots from separate library registrations and import names."""
    strings, syms = image.read('.dynstr'), image.read('.dynsym')
    libs = {}
    for name, key in SOURCES.items():
        w = rows[key]
        addr = w['start']
        require(digest(image.read('.text', addr, w['end'] - addr)) == w['target_body_sha256'], key)
        libs[addr] = name
    dest, proof = {}, {}
    for sec in ('.rela.dyn', '.rela.plt'):
        for addr, info, add in struct.iter_unpack('<QQq', image.read(sec)):
            kind = info & 0xffffffff
            if kind == 8 and add in libs:
                name = libs[add]
                require(name not in dest, ('ambiguous RELATIVE', name))
                dest[name] = addr
                proof[name] = dict(slot=hex(addr), relative=hex(add), callee=SOURCES[name])
            elif kind in (6, 7):
                i = word(syms, 24 * (info >> 32))
                name = strings[i:strings.index(0, i)].decode()
                if (name, kind) not in [('memcpy', 6), ('_Unwind_Resume', 7)]:
                    continue
                require(name not in dest, ('ambiguous import', name))
                dest[name] = addr
                proof[name] = dict(slot=hex(addr), relocation='GLOB_DAT' if kind == 6 else 'JUMP_SLOT')
    jump = dest['_Unwind_Resume']
    plt = image.read('.plt')
    base = image.s['.plt']['address']
    stub = one(base+i for i in range(0, len(plt), 16) if plt[i:i+2] == b'\xff\x25'
               and base+i+6+word(plt, i+2) == jump)
    dest['_Unwind_Resume'] = stub
    proof['_Unwind_Resume']['stub'] = hex(stub)
    return dest, proof


def cfi(image, dest, addr, obj):
    """Use the .eh_frame_hdr pointer, independent CIE and exact compiler LSDA."""
    c, f = (bytearray.fromhex(obj[k]) for k in ('cie', 'fde'))
    a = image.entries[addr]
    require(f[8:12] == bytes(4), 'FDE PC-relative operand')
    if 'lsda' in obj:
        require(c[9:14] == b'zPLR\0' and c[18:25] == b'\x9b\0\0\0\0\x1b\x1b', 'personality')
        require(f[16:21] == b'\x04\0\0\0\0', 'LSDA operand')
        slot = dest['rust_eh_personality']
        cp = one(v for v in image.positions('.eh_frame', re.escape(c[:19]) + b'.{4}' + re.escape(c[23:]))
                 if v + 19 + word(image.read('.eh_frame', v, len(c)), 19) == slot)
        struct.pack_into('<i', c, 19, slot-cp-19)
        table = bytes.fromhex(obj['lsda'])
        table_at = one(image.positions('.gcc_except_table', re.escape(table)))
        struct.pack_into('<i', f, 17, table_at-a-17)
        require(image.read('.gcc_except_table', table_at+1, len(table)) != table, 'LSDA shift')
    else:
        require(c[9:12] == b'zR\0' and f[16] == 0, 'no landing pad')
        cp = one(image.positions('.eh_frame', re.escape(c)))
        table, table_at = b'', None
    require(image.read('.eh_frame', cp, len(c)) == c, 'placed CIE')
    struct.pack_into('<I', f, 4, a+4-cp)
    struct.pack_into('<i', f, 8, addr-a-8)
    return dict(cie=hex(cp), cie_hex=c.hex(), fde=hex(a), fde_hex=f.hex(),
                lsda=hex(table_at) if table else None, lsda_bytes=len(table))


def caller(image):
    a = 0x2a06530
    p = image.entries[a]
    f = image.frame(a)
    require(p+8+word(f, 8) == a and word(f, 12) == 471, 'caller FDE')
    # The caller passes an uninitialized 120 B result area at rsp+0x90.
    code = image.read('.text', a, 33)
    require(code[7:14] == b'\x48\x81\xec\x08\x01\0\0'
            and code[20:29] == b'\x48\x8d\xbc\x24\x90\0\0\0\xe8', 'sret caller')
    address = a + 33 + word(code, 29)
    require(address == START and 0x108 - 0x90 == 3 * 40, 'clone call edge')
    return dict(parent=hex(a), fde=hex(p), site=hex(a+28), prefix=code.hex(), to=hex(address))


def predict(image, objects, rows):
    base = (BASE / 'rebuilt.bin').read_bytes()
    raw = {k: bytes.fromhex(v['raw']) if 'raw' in v else base for k, v in objects.items()}
    shapes = {}
    for k, (name, size, count) in dict(clone=(CLONE, SIZE, 13), readers=(READERS, 537, 13),
                                        drop=(DROP, 50, 2)).items():
        o = objects[k]
        require(name in o['symbol'] and digest(raw[k]) == o['sha256'] and len(raw[k]) == size
                and len(o['fields']) == count and word(bytes.fromhex(o['fde']), 12) == size, k)
        shapes[k] = b'.{4}'.join(spans(raw[k], o['fields']))
    dest, proofs = bindings(image, rows)
    calls = caller(image)
    # The common 50 B drop shape is not unique. Place both GOT references first.
    found = {}
    drop = '.text.' + objects['drop']['symbol']
    # Independently identify the larger projection, then intersect BOTH
    # of its cleanup calls with the qualified Table drop candidates.
    reader = one(image.positions('.text', shapes['readers']))
    table_edges = [reader + off + word(image.read('.text', reader+off, 4), 0) - add
                   for off, _, add, symbol in objects['readers']['fields'] if symbol == drop]
    require(len(table_edges) == 2 and table_edges[0] == table_edges[1], 'drop edges')
    symbols = {}
    for key in ('drop', 'readers'):
        obj = objects[key]
        for _, _, _, symbol in obj['fields']:
            symbols[symbol] = (found['drop']['address'] if symbol == drop else
                               dest[one(name for name in dest if name in symbol)])
        candidates = image.positions('.text', shapes[key])
        def matches(a):
            return a in image.entries and image.read('.text', a, len(raw[key])) == relocate(
                raw[key], obj['fields'], a, symbols)
        qualified = [a for a in candidates if matches(a)]
        addr = table_edges[0] if key == 'drop' else reader
        require(addr in qualified, key + ' caller/template intersection')
        frame = cfi(image, dest, addr, obj)
        require(bytes.fromhex(frame['fde_hex']) == image.frame(addr), key + ' unwind')
        found[key] = dict(address=addr, shape_hits=list(map(hex, candidates)),
                          placed_hits=list(map(hex, qualified)), unwind=frame)
    o, r = objects['clone'], objects['readers']
    witness = found['readers']['address']
    sib = image.read('.text', witness, len(raw['readers']))
    require([x[1:] for x in o['fields']] == [x[1:] for x in r['fields']], 'same named symbols')
    placements = []
    for (off, kind, add, name), (w, *_) in zip(o['fields'], r['fields']):
        require(symbols[name] == witness+w+word(sib, w)-add, 'independent reader edge')
        placements.append(dict(offset=off, kind=kind, addend=add, symbol=name,
                               address=hex(symbols[name]), witness=hex(witness+w)))
    body = relocate(base, o['fields'], START, symbols)
    return body, dict(start=START, end=START+SIZE, node_sha256=NODE, caller=calls,
                      imports=proofs, disjoint=found, fields=placements,
                      unwind=cfi(image, dest, START, o))


def landing_pads(o):
    """Decode the compiler's ULEB call-site table, including the double-panic arm."""
    b = bytes.fromhex(o['lsda'])
    require(b[:5] == b'\xff\x9b\x21\x01\x1c', 'LSDA format')
    cursor = 5

    def value():
        nonlocal cursor
        x = shift = 0
        while True:
            byte = b[cursor]
            cursor += 1
            x |= (byte & 127) << shift
            if byte < 128:
                return x
            shift += 7

    rows = []
    while cursor < 5 + b[4]:
        lo, n, pad, action = (value() for _ in range(4))
        rows.append([lo, lo+n, pad, action])
    require(cursor == 33 and b[cursor:] == b'\x7f' + bytes(6), 'LSDA action')
    require(rows == [[0, 435, 0, 0], [435, 449, 482, 0], [451, 465, 467, 0],
                     [470, 493, 501, 1], [493, SIZE, 0, 0]], 'cleanup intervals')
    return rows


def controls(image, proof, body, o, actual):
    f = proof['unwind']
    frame = image.frame(START)
    require(frame == bytes.fromhex(f['fde_hex']) and len(frame) == 76, 'clone FDE')
    require(body == actual and len(body) == SIZE, 'clone placement')
    for shift in (-1, 1):
        require(image.read('.text', START+shift, SIZE) != body, 'shifted clone')
    sizes = {}
    for key, data, source in [('body', body, actual), ('FDE', bytes.fromhex(f['fde_hex']), frame),
                              ('CIE', bytes.fromhex(f['cie_hex']),
                               image.read('.eh_frame', int(f['cie'], 16), 32)),
                              ('LSDA', bytes.fromhex(o['lsda']),
                               image.read('.gcc_except_table', int(f['lsda'], 16), 40))]:
        require(data == source and data[:-1] != source, key)
        for j in range(len(data)):
            wrong = bytearray(data)
            wrong[j] ^= 1
            require(wrong != source, ('corruption', key, j))
        sizes[key] = len(data)
    wrong_bindings = 0
    for field in proof['fields']:
        at = field['offset']
        # Substitute the next aligned GOT entry or a different call target.
        wrong = bytearray(body)
        struct.pack_into('<i', wrong, at, word(body, at) + (8 if field['kind'] == 9 else 16))
        require(wrong != actual, ('bad symbol', at))
        wrong_bindings += 1
    twins = proof['disjoint']['drop']
    alternatives = [int(v, 16) for v in twins['placed_hits'] if int(v, 16) != twins['address']]
    require(len(alternatives) == 7, 'drop alternatives')
    for other in alternatives:
        wrong = bytearray(body)
        for field in proof['fields']:
            if DROP in field['symbol']:
                j = field['offset']
                struct.pack_into('<i', wrong, j, other-START-j-4)
        require(wrong != actual, ('wrong drop', other))
    return dict(byte_flips=sizes, shifted_text=[-1, 1], bad_operands=wrong_bindings,
                alternate_drop_pairs=len(alternatives), hidden_fills=['cc', '90'])


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--write', action='store_true')
    opts = ap.parse_args()
    objects = json.loads((HERE / 'object.json').read_bytes())
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == NODE, 'wrong target')
    sections, entries = unwind_index(data)
    original = Image(data, {v['name']: v for v in sections},
                     {v['start']: v['fde'] for v in entries if v['section'] == '.text'})
    rows = anchors()
    body, proof = predict(original.detached(0xcc), objects, rows)
    require((body, proof) == predict(original.detached(0x90), objects, rows), 'held-out dependence')
    actual = original.read('.text', START, SIZE)
    raw = (BASE / 'rebuilt.bin').read_bytes()
    obj = objects['clone']
    proof['checks'] = controls(original, proof, body, obj, actual)
    proof['call_sites'] = landing_pads(obj)
    diff = [i for i, (x, y) in enumerate(zip(actual, raw)) if x != y]
    require(diff == [i for j, *_ in obj['fields'] for i in range(j, j+4)], 'unexpected raw diff')
    proof.update(raw_sha256=digest(raw), raw_equal=SIZE-len(diff), placed_sha256=digest(body),
                 placed_exact=SIZE, residual_masks=[], target_sha256=digest(actual))
    print('node #115', NODE, 'direct caller', proof['caller']['site'])
    print('ArchiveIndex::clone', hex(START), 'raw', SIZE-len(diff), 'of', SIZE,
          'placed', SIZE, digest(body))
    for k, item in proof['disjoint'].items():
        print(k, len(item['shape_hits']), 'template hits', len(item['placed_hits']),
              'placed hits, selected', hex(item['address']))
    for field in proof['fields']:
        print('+%03x' % field['offset'], field['address'], 'reader field', field['witness'])
    print('unwind', proof['unwind'])
    print('call sites', proof['call_sites'])
    print('checks', proof['checks'])
    for name, content in [('placed.bin', body),
                          ('comparison.json', (json.dumps(proof, indent=2, sort_keys=True)+'\n').encode())]:
        path = HERE / name
        if opts.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, name)


if __name__ == '__main__':
    main()
