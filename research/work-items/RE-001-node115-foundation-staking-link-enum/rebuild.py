"""RE-001 #3906. Tie StakingLink map and bare variants to one MessagePack decoder."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
base = Path('research/work-items/RE-001-node115-foundation-json-trigger-enum')
spec = importlib.util.spec_from_file_location('orders', base / 'rebuild.py')
orders = importlib.util.module_from_spec(spec)
spec.loader.exec_module(orders)
from compare import bindings, call, census, digest, eh_frame_records, load, rebuild, reference, unwind

A, PARENT, BARE, TAG, IO = 0x2f3c870, 0x3738310, 0x4683bb0, 0x32624a0, 0x3025e80
ARMS = {
    0x30a8750: (b'TradingUser', b'staking_user', 0x344d1c0, 0x348ae40),
    0x31311b0: (b'Requested', b'staking_user', 0x3477520, 0x33e1880),
    0x338e710: (b'StakingUser', b'trading_user', 0x33d2170, 0x33dcf00),
}
DESTS = [0x648f540, BARE, IO, 0x64622f0, TAG, *ARMS, IO, 0x63f0a50, 0x64df4c0]


def text_table(t, symbols, obj, sym, dest, values):
    o, i, b = orders.definition(symbols, obj, sym)
    if not (b == t.read(dest, 16*len(values))):
        raise AssertionError()
    if not (sorted(o.relocs[i]) == list(range(0, len(b), 16))):
        raise AssertionError()
    for x, value in enumerate(values):
        off = x*16
        k, ref, add = o.relocs[i][off]
        if not (k == 1 and struct.unpack_from('<Q', b, off+8)[0] == len(value)):
            raise AssertionError()
        if not (orders.definition(symbols, o, ref, add)[2][:len(value)] == value):
            raise AssertionError()
        if not (t.read(t.rel[dest+off], len(value)) == value):
            raise AssertionError()
        print(hex(dest+off), hex(t.rel[dest+off]), value)


def rip(t, pc):
    if not (t.read(pc, 2) in (b'\x48\x8d', b'\x4c\x8d')):
        raise AssertionError()
    return pc+7+struct.unpack('<i', t.read(pc+3, 4))[0]


def helper_miss(t, objects, symbols, obj, fn, dest):
    # Compare the call forms without registering or rewriting any unequal extent.
    rel = {off: (k, s, add) for off, k, s, add in fn[2]}
    if dest == TAG:
        if not (len(fn[1]) == 1768 and t.fde[dest]-dest == 1769):
            raise AssertionError()
        checks = [(0xa3, 0xa2, 0x33df510, 885, 944)]
    else:
        variant, field, first, second = ARMS[dest]
        if not (len(fn[1]) == 6569 and t.fde[dest]-dest == 6571):
            raise AssertionError()
        checks = [(0xa7, 0xa6, first, 587, 699), (0x8d7, 0x8d7, second, 550, 626)]
        if not (orders.definition(symbols, obj, rel[0x1328][1])[2] == field):
            raise AssertionError()
        if not (t.read(rip(t, dest+0x1327), len(field)) == field):
            raise AssertionError()
        desc = b'struct variant StakingLink::'+variant+b' with 1 element'
        text_table(t, symbols, obj, rel[0x1558][1], rip(t, dest+0x1557), [desc])
    print('miss', hex(dest), len(fn[1]), t.fde[dest]-dest, digest(fn[1]))
    for offset, site, expected, size, n in checks:
        k, sym, add = rel[offset]
        if not ((k, add, fn[1][offset-1]) == (4, -4, 0xe8)):
            raise AssertionError()
        if not ('any_num' in reference(obj, sym)):
            raise AssertionError()
        _, child = orders.linked(objects, obj, sym)
        pc = dest+site
        if not (t.read(pc, 2) == bytes.fromhex('ff15')):
            raise AssertionError()
        slot = pc+6+struct.unpack('<i', t.read(pc+2, 4))[0]
        if not (t.rel[slot] == expected and t.fde[expected]-expected == n):
            raise AssertionError()
        if not (len(child[1]) == size):
            raise AssertionError()
        print('direct vs GOT', hex(offset-1), hex(pc), hex(slot), hex(expected), size, n)


def measure(t, dirs):
    objects, control = load(dirs, 'trigger.trigger.*.rcgu.o')
    symbols = {s.name: (o, s) for o in objects for s in o.st.iter_symbols()
               if s.name and isinstance(s['st_shndx'], int)}
    obj, fn = orders.pick(objects, 'StakingLink', 'deserialize_enum')
    name, body, fields, _, _ = fn
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    code = t.read(A, t.fde[A]-A)
    if not (len(code) == 555 and bindings(A, code, fields) == DESTS):
        raise AssertionError()
    stats = orders.compare(t, A, fn)
    if not (stats['relocation_qualified'] and not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    table = unwind(t, frame, obj, fn)
    if not (rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    caller, mp = orders.pick(objects, 'StakingLink', '4Rows', 'visit_map')
    if not (len(mp[1]) == 853 and t.fde[PARENT]-PARENT == 854):
        raise AssertionError()
    if not (bindings(PARENT, t.read(PARENT, 854), mp[2][:6])[1:] == [
        0x45a0ec, 0x2f660a0, 0x7db4b0, 0x6491e68, A]):
        raise AssertionError()
    if not (reference(caller, mp[2][5][2]) == name):
        raise AssertionError()
    if not (orders.definition(symbols, caller, mp[2][3][2])[2] == t.read(0x7db4b0, 11) == b'StakingLink'):
        raise AssertionError()
    text_table(t, symbols, caller, mp[2][4][2], 0x6491e68, [b'Requested', b'TradingUser', b'StakingUser'])
    call(t, PARENT, 0x17a, A)
    call(t, A, 0xc3, BARE)
    call(t, BARE, 0x17, TAG)
    call(t, A, 0x18e, TAG)
    for off in (0x11d, 0x138, 0x178):
        if not (code[off:off+3] == bytes.fromhex('83f801')):
            raise AssertionError()
    neg, ctrl = orders.pick(control, 'StakingLink', 'deserialize_enum')
    if not (len(ctrl[1]) == 546):
        raise AssertionError()
    glue = [orders.linked(control, neg, s)[1] for _, _, s, _ in ctrl[2]
            if 'std2io5error5Error' in reference(neg, s)]
    if not (glue and all(len(f[1]) == 206 for f in glue)):
        raise AssertionError()
    print('control', digest(ctrl[1]), len(ctrl[1]), len(glue[0][1]))
    names = []
    for (x, k, s, add), dest in zip(fields, DESTS, strict=True):
        label = reference(obj, s)
        names.append(label)
        if not (add == -4 and body[x:x+4] == bytes(4)):
            raise AssertionError()
        if k == 2:
            orders.check_data(t, symbols, obj, s, dest)
        elif k == 9:
            if not (dest == 0x64df4c0 and t.rel[dest] == 0x1680cab and 'panic_in_cleanup' in label):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (k == 4 and label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (k == 4):
                raise AssertionError()
            o, f = orders.linked(objects, obj, s)
            if dest in ARMS or dest == TAG:
                helper_miss(t, objects, symbols, o, f, dest)
            else:
                check = orders.compare(t, dest, f)
                if not (check['relocation_qualified']):
                    raise AssertionError()
                print('qualified', hex(dest), check['raw_equal_bytes'], len(f[1]), digest(f[1]))
                if dest == BARE:
                    if not (bindings(BARE, t.read(BARE, 193), f[2]) == [
                        TAG, 0x64919a8, 0x3046ce0, 0x64919a8, 0x3046ce0, 0x64919b8, 0x3046ce0]):
                        raise AssertionError()
                    if not (reference(o, f[2][0][2]) == reference(obj, fields[4][2])):
                        raise AssertionError()
                    for index, addr, field in [(1, 0x64919a8, b'staking_user'), (3, 0x64919a8, b'staking_user'),
                                               (5, 0x64919b8, b'trading_user')]:
                        text_table(t, symbols, o, f[2][index][2], addr, [field])
                else:
                    if not (dest == IO and 'std2io5error5Error' in label):
                        raise AssertionError()
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != DESTS):
            raise AssertionError()
    if not (names[2] == names[8]):
        raise AssertionError()
    for bad in (t.read(A+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
    rels = census.rows_for(fn)
    for r in rels:
        del r['symbol']
    print(hex(A), stats['raw_equal_bytes'], len(body), stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=PARENT+0x17a,
               exception_table=table, bindings=DESTS, body_sha256=digest(body),
               target_body_sha256=digest(code), **stats)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    body, row = measure(t, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if not ((HERE / name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()
