"""RE-001 #3906. Check clocked failure writers against Linux x86-64 node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, fde_extents, linked, sha
from verify import callers, check_cie, helper, imports, unwind

EVENTS = {
    0x2d4d750: ('evm_fail', 0x25f0600, 0x605752, b'could not send evm kvs',
                [(0x2accee0, 0x2acf20b, 0x2acf24f), (0x2ad0db0, 0x2ad31e7, 0x2ad321c)]),
    0x2d4d9d0: ('abci_fail', 0x25ecc10, 0x60571d, b'could not send abci_state',
                [(0x2accee0, 0x2acee90, 0x2aceeda), (0x2ad0db0, 0x2ad2e66, 0x2ad2eb0)]),
}
SLOTS = {0x64e0990: 0x1629690, 0x64e0f80: 0x1546570, 0x64df4a0: 0x635de30,
         0x64e0020: 0x14c3b30, 0x64e0f88: 0x64ffe50}
STEMS = ['Utc3now', 'Writer6rolled', '_rjem_sdallocx', 'Liner3new', 'records..Liner',
         'records3put', 'metrics5FLUSH', 'Liner4file', '9flush_buf', 'io..error..Error',
         '_rjem_sdallocx', '_rjem_sdallocx', '_Unwind_Resume']
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def objects(directory):
    for path in sorted(directory.glob('probe*.o')):
        obj = c.Obj(path)
        for fn in obj.funcs:
            yield obj, fn


def decode(t, start):
    b = t.read(start, t.fde[start]-start)
    ins = list(MD.disasm(b, start))
    if not (sum(i.size for i in ins) == len(b)):
        raise AssertionError()
    return ins


def compare(root, t, frames, sites):
    models = list(objects(root))
    windows = []
    pool = b''
    for a, (name, put, label, text, refs) in EVENTS.items():
        if not (sites[a] == [[hex(owner), hex(call)] for owner, _, call in refs]):
            raise AssertionError()
        if not (t.read(label, len(text)) == text):
            raise AssertionError()
        for owner, load, call in refs:
            seq = {i.address: i for i in decode(t, owner) if load <= i.address <= call}
            first = seq[load]
            if not (first.mnemonic == 'lea' and 'rip' in first.op_str):
                raise AssertionError()
            if not (load+first.size+struct.unpack('<i', first.bytes[-4:])[0] == label):
                raise AssertionError()
            if not (any(i.mnemonic == 'mov' and i.op_str.endswith(', '+hex(len(text)))
                       for i in seq.values())):
                raise AssertionError()
            if not (seq[call].mnemonic == 'call' and seq[call].op_str == hex(a)):
                raise AssertionError()
            print(hex(owner), hex(load), text, t.read(load, call+5-load).hex())
        child = decode(t, put)
        calls = [int(i.op_str, 16) for i in child if i.mnemonic == 'call'
                 and i.op_str.startswith('0x')]
        if not (calls[:7] == [0x2506050, 0x25bf330, 0x26a71c0, 0x2774670,
                             0x25f9bf0, 0x25bf330, 0x14c37f0]):
            raise AssertionError()
        literals = [i.address+i.size+struct.unpack('<i', i.bytes[-4:])[0] for i in child
                    if i.mnemonic == 'lea' and 'rip' in i.op_str]
        if not (literals == ([0x459fd8, 0x5f144d] if name == 'abci_fail' else [])):
            raise AssertionError()
        if not (t.read(0x459fd8, 4) == b'true' and t.read(0x5f144d, 5) == b'false'):
            raise AssertionError()
        print(hex(put), list(map(hex, calls)), list(map(hex, literals)))

        [(obj, fn)] = [(o, f) for o, f in models if f[0] == name]
        source = fn[1]
        if not (len(source) == 640 and t.fde[a] == frames[a]['end'] == a+640):
            raise AssertionError()
        b = t.read(a, len(source))
        fields = c.rows_for(fn)
        dests = [0x64e0990, 0x64e0f80, 0x64df4a0, 0x64e0020, 0x2df6940,
                 put, 0x64e0f88, 0x14c3950, 0x1533e80, 0x14c4d00, 0x64df4a0,
                 0x64df4a0, 0x63f0a50]
        diff = c.byte_progress.compare(source, b, fields)
        if not (diff['relocation_qualified'] and linked(a, b, fields) == dests):
            raise AssertionError()
        counts, errors, _ = c.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError()
        print(name, hex(a), sha(source), sha(b), diff)
        print(b.hex())
        eh = unwind(t, obj, fn, frames[a])
        eh['cie_hex'] = check_cie(t, obj, fn, frames[a])
        print(eh)
        placed = bytearray(source)
        misses = {}
        for dest, stem, field, (x, k, sym, add) in zip(dests, STEMS, fields, fn[2], strict=True):
            if not (add == -4 and k == (9 if dest in SLOTS else 4)):
                raise AssertionError()
            symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            if not (stem in symbol and source[x:x+4] == bytes(4)):
                raise AssertionError()
            # Keep the full local symbol for object lookup. Only its
            # build-specific LLVM suffix is omitted from the report.
            display = symbol.split('.llvm.', 1)[0]
            field.update(destination=hex(dest), symbol=display)
            print(x, k, add, display, hex(dest))
            struct.pack_into('<i', placed, x, dest+add-(a+x))
            if dest in SLOTS:
                if not (t.rel[dest] == SLOTS[dest]):
                    raise AssertionError()
                field['pointee'] = hex(SLOTS[dest])
            elif dest != 0x63f0a50:
                results = [helper(t, unit, g, dest) for unit, g in models if g[0] == symbol]
                if not (results and all(r['status'] == 'length' for r in results)):
                    raise AssertionError()
                misses[hex(dest)] = results
        if not (placed == b):
            raise AssertionError()
        print(misses)

        def accept(start, body):
            return (c.byte_progress.compare(source, body, fields)['relocation_qualified']
                    and linked(start, body, fields) == dests)

        for shift in (-1, 1):
            if not (not accept(a+shift, t.read(a+shift, len(b)))):
                raise AssertionError()
        for i in range(len(b)):
            corrupt = bytearray(b)
            corrupt[i] ^= 1
            if not (not accept(a, corrupt)):
                raise AssertionError()
        hits = [x for x in t.bylen[640] if c.byte_progress.compare(
            source, t.read(x, 640), fields)['relocation_qualified']]
        if not (set(EVENTS) <= set(hits)):
            raise AssertionError()
        if not ([x for x in hits if accept(x, t.read(x, 640))] == [a]):
            raise AssertionError()
        print('rejected 640 flips and both shifts, equal lengths', len(t.bylen[640]),
              'qualified before binding', [hex(x) for x in hits])
        windows.append(dict(start=a, end=a+640, rust_symbol=name, comparison=diff,
                            component='foundation', dependency=None, offset=len(pool),
                            helper_misses=misses, callers=sites[a], operands=dict(counts),
                            symbol='Clocked gossip writer for '+text.decode(),
                            raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
                            body_sha256=sha(source), target_body_sha256=sha(b)))
        pool += source
    if not (pool[:640] == pool[640:]):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='probe', windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               unique_bodies=1, windows=windows)
    return {'bodies.bin': pool, 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    sites = callers(t, set(EVENTS))
    result = compare(args.root/'first', t, frames, sites)
    if not (result == compare(args.root/'second', t, frames, sites)):
        raise AssertionError()
    for name, *_ in EVENTS.values():
        [b] = [f[1] for o, f in objects(args.root/'control') if f[0] == name]
        print('borrowed', name, len(b), sha(b))
        if not (len(b) == 587):
            raise AssertionError()
    for file, data in result.items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
