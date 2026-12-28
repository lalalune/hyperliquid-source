"""RE-008 #3926. Static, two-window #115 prediction. Python 3.10+, stdlib."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ITEM = HERE.name
NODE = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FOLD, SEARCH, ROWS = 0x294af20, 0x294bd80, 0x2351d60
SIZES = {FOLD: 519, SEARCH: 782}
# Hashes of the original compiled bytes and the source-only relocation tuples.
INPUTS = {
    FOLD: ('jail-actions-fold',
           '859d68daffe4b8573ed6b77596629dafa4f545f4ebfc5f57b1b7d9eea0b3548c',
           '77e6b07b79ebd3545cf8b3535a085d14ba6a481d50473b6b58b47b906cc056fa'),
    SEARCH: ('consensus-timeout-search',
             'cd281a5e74f305a1565ee8430e8654a4b4cf1e58d3017baac7cade28f8a4202b',
             '8523a488045e1e9505a78a21da2a162dfcdf3772273bc279071ec4675929d5b4'),
    ROWS: ('consensus-timeout-rows',
           '35299ec429b3bbaa5c4de672a24fc83269ac60a85e475724d43b810c54d03a59',
           '6b30c9f31b6a7371a3260b12afddcb45d9553642b54963f53de3581b70aa753f')
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def one(values):
    (x,) = values
    return x


def agree(choices):
    check(len(choices) == 1, 'disjoint witnesses disagree')
    return one(choices)


def digest(data):
    return sha256(data).hexdigest()


def source(root, va):
    name, body_hash, rel_hash = INPUTS[va]
    path = 'research/work-items/RE-008-node115-' + name
    d = root / path
    keep = {'target_sha256', 'models', 'address', 'bytes', 'source_offset', 'fields',
            'offset', 'kind', 'addend', 'symbol'}
    doc = json.loads((d / 'records.json').read_bytes(),
                     object_hook=lambda x: {k: v for k, v in x.items() if k in keep})
    m = one(m for m in doc['models'] if int(m['address'], 16) == va)
    check(doc['target_sha256'] == SHA and m['source_offset'] == 0, path)
    body = (d / 'bodies.bin').read_bytes()[:m['bytes']]
    # Project only compiler metadata. No referents, slot, target or comparison results.
    rel = [(f['offset'], f['kind'], f['addend'], f['symbol']) for f in m['fields']]
    check(digest(body) == body_hash and
          digest(json.dumps(rel, separators=(',', ':')).encode()) == rel_hash, path)
    return body, rel, path


def i32(data, pos):
    return struct.unpack_from('<i', data, pos)[0]


def edge(code, va, at, opcode):
    op = bytes.fromhex(opcode)
    check(at >= 0 and code.startswith(op, at), f'bad opcode at {va+at:#x}')
    p = at + len(op)
    return va + p + 4 + i32(code, p)


class Image:
    """Only materialize metadata and disjoint witnesses during prediction."""
    def __init__(self, stream):
        self.stream = stream
        h = stream.read(64)
        check(h[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', h, 16) == (3, 62), 'PIE')
        count, names = struct.unpack_from('<HH', h, 60)
        stream.seek(struct.unpack_from('<Q', h, 40)[0])
        headers = [struct.unpack('<IIQQQQIIQQ', stream.read(64)) for _ in range(count)]
        stream.seek(headers[names][4])
        strings = stream.read(headers[names][5])
        self.sections = {strings[r[0]:].split(b'\0', 1)[0].decode(): r[3:6] for r in headers}
        base, table = self.section('.eh_frame_hdr')
        check(table[:4] == bytes.fromhex('011b033b'), 'unwind encoding')
        self.fdes = {base+a: base+b for a, b in struct.iter_unpack('<ii', table[12:])}
        check(len(self.fdes) == i32(table, 8), 'unwind count')
        self.slots = {}
        self.imports = {}
        syms, names = self.section('.dynsym')[1], self.section('.dynstr')[1]
        start, _, size = self.sections['.got']
        for section, kind in [('.rela.dyn', 6), ('.rela.plt', 7)]:
            for slot, info, add in struct.iter_unpack('<QQq', self.section(section)[1]):
                if info == 8 and start <= slot <= start+size-8:
                    check(slot not in self.slots, 'duplicate GOT')
                    self.slots[slot] = add
                if info & 0xffffffff == kind:
                    p = i32(syms, 24 * (info >> 32))
                    sym = names[p:names.index(b'\0', p)].decode()
                    if (kind, sym) in ((6, 'memcpy'), (6, 'memcmp'), (7, '_Unwind_Resume')):
                        check(add == 0 and sym not in self.imports, 'ambiguous import')
                        self.imports[sym] = slot
        base, plt = self.section('.plt')
        self.resume = one(base+p for p in range(0, len(plt)-5, 16)
                          if plt[p:p+2] == b'\xff\x25' and
                          edge(plt, base, p, 'ff25') == self.imports['_Unwind_Resume'])

    def read(self, name, va, n):
        start, off, size = self.sections[name]
        check(start <= va <= va+n <= start+size, 'section bounds')
        check(all(va+n <= a or va >= a+z for a, z in SIZES.items()), 'held-out read')
        self.stream.seek(off+va-start)
        b = self.stream.read(n)
        check(len(b) == n, 'short read')
        return b

    def section(self, name):
        a, _, n = self.sections[name]
        return a, self.read(name, a, n)

    def fde(self, va):
        p = self.fdes[va]
        f = self.read('.eh_frame', p, 21)
        cie = self.read('.eh_frame', p+4-i32(f, 4), 25)
        check(p+8+i32(f, 8) == va and i32(f, 12) > 0, 'FDE range')
        check((f[16] == 0 and cie[8:17] == bytes.fromhex('017a5200017810011b')) or
              (f[16] == 4 and cie[8:18] == bytes.fromhex('017a504c520001781007')
               and cie[23:25] == b'\x1b\x1b'), 'CIE/LSDA encoding')
        return i32(f, 12), p+17+i32(f, 17) if f[16] else None

    def body(self, a):
        return self.read('.text', a, self.fde(a)[0])

    def got(self, dest):
        return one(s for s, v in self.slots.items() if v == dest)

    def pads(self, va):
        length, ptr = self.fde(va)
        data = self.read('.gcc_except_table', ptr, 2048)
        check(data[:2] == b'\xff\x9b', 'LSDA header')
        p = 2

        def uleb():
            nonlocal p
            value = 0
            for shift in range(0, 64, 7):
                b = data[p]
                p += 1
                value |= (b & 127) << shift
                if b < 128:
                    return value
            raise ValueError('ULEB')

        uleb()  # type table offset
        check(uleb() == 1, 'call-site encoding')
        end = uleb() + p
        result = {}
        while p < end:
            pos, n, pad, action = uleb(), uleb(), uleb(), uleb()
            check(pos+n <= length and pad < length and pos not in result, 'call-site entry')
            if pad and action == 0:
                result[pos] = (n, pad)
        check(p == end, 'call-site length')
        return result


def registry(root):
    index = json.loads((root / 'research/byte-windows.json').read_bytes())
    check(index['targets']['node115'] == {'path': NODE, 'sha256': SHA}, 'registry target')

    def rows(name):
        p = 'research/byte-windows/' + name + '.json'
        check(p in index['shards'], p)
        return [w for w in json.loads((root / p).read_bytes())['windows']
                if w['target'] == 'node115']
    return rows


def anchor(image, row):
    a = row['start']
    body = image.body(a)
    check(a+len(body) == row['end'] and
          digest(body) == row['target_body_sha256'] == row['source']['body_sha256'], row['id'])
    return a


def trees(root, image, rows, free):
    caller = image.body(ROWS)
    row = one(w for w in rows('re-008-node115-consensus-timeout-rows') if w['start'] == ROWS)
    anchor(image, row)
    obj, rel, _ = source(root, ROWS)
    check(len(obj) == len(caller), 'collector')
    # Select disjoint call sites by Rust type and drop operation, ignoring their recorded bindings.
    def typed(fragment, count):
        offsets = [p for p, k, a, s in rel
                   if fragment in s and '4rows7TimeoutE' in s and (k, a) == (4, -4)]
        check(len(offsets) == count and all(obj[p-1:p+4] == b'\xe8'+bytes(4)
                                            for p in offsets), fragment)
        return one({edge(caller, ROWS, p-1, 'e8') for p in offsets})

    check(sum('10of_members0' in s for _, _, _, s in rel) == 4, 'closure name ambiguity')
    check(typed('8Iterator8try_fold', 2) == SEARCH, 'collector to search')
    it = typed('4rows7TimeoutENtNtNtCsgEmfK2I1SDS_4core3ops4drop4Drop4drop', 2)
    scalar = typed('13drop_in_placeNtNt', 2)
    pairs = typed('13drop_in_placeSTAhj14_', 6)
    a, b, c = map(image.body, (it, scalar, pairs))
    outer = one({edge(a, it, i, 'e8') for i in (0x19, 0x62)})
    inner = agree({edge(b, scalar, 0x96, 'e8'), edge(c, pairs, 0xe6, 'e8')})
    check(edge(b, scalar, 0x1f, 'ff25') == free and
          b[0x15:0x1f] == bytes.fromhex('48c1e005488d344031d2'), '96-byte row release')
    # Independent layout check. A matching allocation size alone is ambiguous.
    steps = [w for w in rows('dep-rust-alloc-02') if w['label'].endswith('::dying_next')]
    candidates = {}
    for size, chosen in ((224, outer), (72, inner)):
        leaf = (11*(20+size) + 12 + 7) & ~7
        matches = []
        for w in steps:
            x = image.body(w['start'])
            if (x.startswith(b'\x0f\xb7\x8f'+struct.pack('<I', leaf-2), 0x40)
                and b'\x41\xbc'+struct.pack('<I', leaf) in x
                and b'\xbe'+struct.pack('<I', leaf+96) in x):
                matches.append(anchor(image, w))
        check(chosen in matches, 'iterator layout')
        candidates[size] = sorted(matches)
    other = one(set(candidates[72]) - {inner})
    proof = dict(collector=hex(ROWS), iterator_drop=hex(it), timeout_drop=hex(scalar),
                 slice_drop=hex(pairs), steps_examined=len(steps),
                 leaf_candidates={str(k): list(map(hex, v)) for k, v in candidates.items()})
    return outer, inner, other, proof


def fold(image, clock, drop, panic):
    collect = 0x2378130
    code = image.body(collect)
    check(edge(code, collect, 0x9d, 'e8') == FOLD and
          edge(code, collect, 0xe0, 'e8') == image.resume and
          edge(code, collect, 0xe5, 'ff15') == panic, 'fold collector')
    owner = 0x2e098e0
    code = image.body(owner)
    check(edge(code, owner, 0x2e0b09f-owner, 'e8') == collect, 'owner to collector')
    uses, seconds = [], set()
    # All six-byte cleanup-protected calls of the clock in this enclosing routine.
    for p, (n, pad) in image.pads(owner).items():
        if n != 6 or code[p:p+2] != b'\xff\x15' or edge(code, owner, p, 'ff15') != clock:
            continue
        copy = image.imports['memcpy']
        check(all(edge(code, owner, p+j, 'ff15') == copy for j in (-6, 38, 111)), 'copies')
        # Saved 240 bytes at +0x4b0, same input copied to block +16 after (1, RAX).
        check(code[p-27:p-6] == bytes.fromhex('488dbc24b0040000488db42430070000baf0000000')
              and code[p+6:p+38] == bytes.fromhex(
                  '48c7442450010000004889442458488d7c2460488db42430070000baf0000000')
              and code[p+44:p+84] == bytes.fromhex(
                  '48899c2450010000c6842458010000004488bc246d010000488dbc2420020000488d74245041b501')
              and code[p+90:p+111] == bytes.fromhex(
                  '488d5c2450488db42420020000ba680100004889df'), 'parameter/result shape')
        seconds.add(edge(code, owner, p+84, 'ff15'))
        check(code[pad:pad+11] == bytes.fromhex('4889c3488dbc24b0040000')
              and edge(code, owner, pad+11, 'e8') == drop, 'cleanup of saved object')
        uses.append([hex(owner+p), hex(owner+p+84), hex(owner+pad+11)])
    check(len(uses) == 2, 'owner samples')
    # A different FDE builds the block inline at RSP+8, with no intervening call.
    peer = 0x5a70c20
    b = image.body(peer)
    check(edge(b, peer, 0x18, 'ff15') == clock and
          b[0x2f:0x3d] == bytes.fromhex('48c7442408010000004889442410') and
          b[0x5e:0x7e] == bytes.fromhex(
              '48899c2408010000c6842410010000004088ac2425010000488d7424084c89ff'), 'peer block')
    seconds.add(edge(b, peer, 0x7e, 'ff15'))
    slot = agree(seconds)
    check(image.got(image.slots[slot]) == slot, 'opaque GOT')
    extent, _ = image.fde(image.slots[slot])
    return slot, dict(owner=hex(owner), clock_second_cleanup=uses,
                      inline_peer=[hex(peer+0x18), hex(peer+0x7e)], opaque_extent=extent)


def predict(root, image, rows):
    def named(shard, label):
        return anchor(image, one(w for w in rows(shard) if label in w['label']))

    free = image.got(named('dep-native-libraries-02', ' _rjem_sdallocx'))
    panic = image.got(named('dep-rust-core-01', '4core9panicking16panic_in_cleanup'))
    clock = image.got(named('fp-foundation-3906-dec24-wave8', 'next unique millisecond timestamp'))
    drop = named('rust-core-p06-action-drop-coin-maps', 'drop_in_place$LT$node115_alt_trading_action_deserialize..Action$GT$')
    outer, inner, alt, tree_proof = trees(root, image, rows, free)
    second, fold_proof = fold(image, clock, drop, panic)
    copy, compare = image.imports['memcpy'], image.imports['memcmp']
    # source symbol fragment, relocation kind, predicted S, wrong S, independent basis
    bindings = [
        ('memcpy', 9, copy, compare, 'memcpy GLOB_DAT'),
        ('memcmp', 9, compare, copy, 'memcmp GLOB_DAT'),
        ('_rjem_sdallocx', 9, free, copy, 'jemalloc name + Timeout release'),
        ('7TimeoutE10dying_next', 4, outer, inner, 'IntoIter drop x2 + 224-byte value'),
        ('Ahj14_Ayj9_E10dying_next', 4, inner, alt, 'Timeout and pair-slice drops + 72-byte value'),
        ('2up10next_nonce', 9, clock, second, 'clock registry + three block producers'),
        ('2up4sign', 9, second, clock, 'second call of three block producers'),
        ('2up6ActionE', 4, drop, outer, 'Action drop + two LSDA cleanup calls'),
        ('16panic_in_cleanup', 9, panic, clock, 'core name + collector unwind'),
        ('_Unwind_Resume', 4, image.resume, drop, 'JUMP_SLOT to PLT + collector unwind')]
    return bindings, dict(timeout=tree_proof, fold=fold_proof)


def place(root, image, va, bindings):
    obj, rel, path = source(root, va)
    check(image.fde(va)[0] == len(obj) == SIZES[va], 'full FDE')
    built = bytearray(obj)
    fields = []
    for p, kind, add, sym in rel:
        _, _, dest, wrong, basis = one(b for b in bindings if b[0] in sym and kind == b[1])
        op = one(x for x in ({4: ['e8'], 9: ['ff15', '488b2d']}[kind])
                 if obj[:p].endswith(bytes.fromhex(x)))
        check(0 < p <= len(obj)-4 and built[p:p+4] == bytes(4) and add == -4, 'source operand')
        word = struct.pack('<i', dest + add - (va+p))
        built[p:p+4] = word
        check(edge(built, va, p-len(op)//2, op) == dest, 'operand round trip')
        target = image.slots.get(dest, sym if kind == 9 else dest)
        fields.append(dict(offset=p, opcode=op, kind=kind, addend=add, symbol=sym,
                           original=obj[p:p+4].hex(), assigned=word.hex(), destination=hex(dest),
                           referent=hex(target) if isinstance(target, int) else target,
                           derivation=basis, wrong_destination=hex(wrong)))
    check(len(fields) == (6 if va == FOLD else 8), 'field count')
    return obj, bytes(built), dict(va=hex(va), source=path+'/bodies.bin', length=len(obj),
                                  source_sha256=digest(obj), placed_sha256=digest(built), fields=fields)


def challenge(root, image, rows, proof, bindings):
    # In-memory intervention on ONE disjoint witness, before opening either test range.
    original = image.body
    scalar = int(proof['timeout']['timeout_drop'], 16)
    for va, pos, role in [(scalar, 0x97, 'Ahj14_Ayj9_E10dying_next'),
                          (0x5a70c20, 0x80, '2up4sign')]:
        wrong = one(b[3] for b in bindings if b[0] == role)
        changed = bytearray(original(va))
        struct.pack_into('<i', changed, pos, wrong - (va+pos+4))
        with patch.object(image, 'body', lambda a: bytes(changed) if a == va else original(a)):
            try:
                predict(root, image, rows)
            except ValueError as exc:
                check(str(exc) == 'disjoint witnesses disagree', 'unexpected rejection')
                print(f'Witness field {va+pos:#x} redirected to {wrong:#x}: {exc}')
            else:
                raise ValueError('conflicting witness accepted')


def diffs(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def compare(stream, text, va, obj, built, rec):
    # First access to either tested body. The complete output is already immutable.
    start, off, size = text
    check(start <= va < va+len(obj) <= start+size, 'text bounds')
    stream.seek(off+va-start)
    observed = stream.read(len(obj))
    before, after = diffs(obj, observed), diffs(built, observed)
    rec.update(target_sha256=digest(observed), original_differences=before, placed_differences=after)
    print(f'{va:#x} raw {len(obj)-len(before)}/{len(obj)} placed {len(obj)-len(after)}/{len(obj)}'
          f' original differences {len(before)} remaining {after}')
    check(not after, 'placement mismatch')
    for f in rec['fields']:
        p = f['offset']
        bad = int(f['wrong_destination'], 16)
        trial = bytearray(built)
        struct.pack_into('<i', trial, p, bad + f['addend'] - (va+p))
        misses = diffs(trial, observed)
        check(misses and all(p <= i < p+4 for i in misses), 'wrong destination survived')
        f['checks'] = dict(original_differences=sum(p <= i < p+4 for i in before),
                           placed_differences=0, wrong_differences=misses)
        print(f"  +{p:#05x} {f['original']} -> {f['assigned']} S={f['destination']}"
              f" wrong {bad:#x} rejected at {misses}")


def run(root):
    print(f'{ITEM} | RE-008 #3926 | Python {platform.python_version()} | static Linux x86-64')
    print(f'node #115 SHA-256 {SHA}')
    files = json.loads((root / 'provenance/artifacts.json').read_bytes())['files']
    check(one(f['sha256'] for f in files if f['path'] == NODE) == SHA, 'artifact provenance')
    rows = registry(root)
    with (root / NODE).open('rb') as stream:
        image = Image(stream)
        for va in SIZES:
            try:
                image.body(va)
            except ValueError as error:
                check(str(error) == 'held-out read', 'unexpected reader error')
            else:
                raise ValueError('unguarded target')
        bindings, proof = predict(root, image, rows)
        predictions = {a: place(root, image, a, bindings) for a in SIZES}
        placed = b''.join(b for _, b, _ in predictions.values())
        print('Both early reads blocked, old field destinations excluded. Frozen SHA-256', digest(placed))
        challenge(root, image, rows, proof, bindings)
        print(json.dumps(proof, separators=(',', ':')))
        stream.seek(0)
        sha = sha256()
        for block in iter(lambda: stream.read(1 << 20), b''):
            sha.update(block)
        check(sha.hexdigest() == SHA, 'target hash')
        windows = rows('seven-consensus-01-1226')
        offset = 0
        for va, (obj, built, rec) in predictions.items():
            compare(stream, image.sections['.text'], va, obj, built, rec)
            row = one(w for w in windows if w['start'] == va)
            check(row['end'] == va+len(obj) and row['target_body_sha256'] == rec['target_sha256'],
                  'registered extent')
            while row['source']['path'] != rec['source']:
                row = row['prior_candidate']
            check(row['source']['body_sha256'] == digest(obj), 'original registry source')
            rec['placed_offset'] = offset
            offset += len(built)
    records = dict(node115_sha256=SHA, witnesses=proof, placed_sha256=digest(placed),
                   bodies=[r for _, _, r in predictions.values()])
    return {'placed.bin': placed, 'records.json': (json.dumps(records, indent=1)+'\n').encode()}


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    cli.add_argument('--write', action='store_true', help='regenerate the two prediction files')
    args = cli.parse_args()
    for name, data in run(args.root.resolve()).items():
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
    print('PASS: two complete FDEs, two witness controls, 14 field controls, no masks')
