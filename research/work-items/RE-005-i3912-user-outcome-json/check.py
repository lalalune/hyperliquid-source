"""RE-005 #3912. Buffered UserOutcomeAction JSON enum visitor."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))


from elftools.elf.elffile import ELFFile

A, N = 0x3b4d880, 12725
# The nine tables share an object section. Use the next table start or
# section end as the bound, avoiding overlapping suffix comparisons.
TABLES = {62: 15, 196: 4, 93: 4, 431: 4, 2203: 15, 3744: 15, 865: 15, 4896: 15, 5274: 4}
METHODS = {0x6471e98: 0x3b5f040, 0x6471318: 0x3b5efb0, 0x646fb08: 0x5c4f180,
           0x6473b80: 0x5c4ef80, 0x6472498: 0x3b5efb0, 0x64728b8: 0x3b5efb0, 0x6471b18: 0x3b5efb0}


def local_method(elf, name, off):
    # These slot relocations refer to local sections rather than named symbols.
    syms = elf.get_section_by_name('.symtab')
    obj, = syms.get_symbol_by_name(name)
    for k in (off, 24):
        sec = elf.get_section(obj['st_shndx'])
        rel, = [r for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                if r['r_offset'] == obj['st_value'] + k]
        obj = syms.get_symbol(rel['r_info_sym'])
    assert rel['r_addend'] == 0 and obj['st_info']['type'] == 'STT_SECTION'
    fn, = [st for st in syms.iter_symbols() if st['st_shndx'] == obj['st_shndx']
           and st['st_info']['type'] == 'STT_FUNC' and st['st_value'] == 0]
    return fn.name


def collect(folder):
    objects = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for s, x, ops in R.read_object(path)[0]:
            objects.setdefault(s, []).append((x, ops, path))
    fs = R.read_objects(folder)

    item, = [r for r in fs if 'UserOutcomeAction' in r[0] and 'visit_enum' in r[0] and len(r[1]) == N]
    s, b, ops = item
    (_, _, path), = objects[s]
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {N}) if r[0] == s]
    assert raw == b
    fields = [(q, (k, v[:TABLES[q['offset']]] if k == 'table' else v)) for q, (k, v) in ops]
    records, blob = R.records(image, {A: ((s, b, fields), 'literals')}, b'')
    data = shared['data_refs'](folder, s, [q['offset'] for q, (k, _) in ops if k == 'data'])
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        for off, v in data.items():
            if len(v) == 4:
                continue
            name = v[1] or local_method(elf, s, int(off))
            (x, refs, _), = objects[name]
            refs, = [rr for sym, raw, rr in fs if sym == name and raw == x]
            v[1:] = [R.short(name), x.hex(), [q for q, _ in refs],
                     [[k, R.short(w) if k == 'symbol' else w] for _, (k, w) in refs]]
    calls = []
    a = A
    for q, (k, v) in fields:
        if k != 'symbol':
            continue
        p = q['offset']
        addr = image.operand(a, p)
        dest = image.pointers.get(addr, addr) if q['kind'] == 9 else addr
        h = dict(off=p, address=addr, dest=dest, name=R.short(v))
        if dest in image.ends:
            t = image.body(dest)
            h.update(target=R.digest(t), extent=len(t))
            local = [r for r in objects.get(v, []) if r[2] == path] or objects.get(v, [])
            if len(local) == 1:
                x, child_fields, _ = local[0]
                h.update(size=len(x), source=R.digest(x))
                if len(x) == len(t):
                    m = R.compare(x, t, [r for r, _ in child_fields])
                    h['differences'] = len(m['non_relocation_difference_offsets'])
        calls.append(h)
    return dict(R.pack(records), fde=frames.get(A)['fde'], target=R.digest(image.body(A)),
                cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), data=data, calls=calls,
                result=R.compare(b, image.body(A), [q for q, _ in fields])), blob


def check(doc, blob):
    rec, = R.unpack(doc)
    assert doc['target_sha256'] == R.SHA and rec['start'] == A and len(blob) == N
    assert 'UserOutcomeAction' in rec['symbol'] and 'visit_enum' in rec['symbol']
    print(R.SHA, R.measure(image, [rec], blob))
    fr = frames.get(A)
    assert fr['fde'] == doc['fde'] == 0x123a1c8 and fr['size'] == N and len(doc['lsda']) == 1184
    assert U.compare(fr, frames.read, *(bytes.fromhex(doc[k]) for k in ('cie', 'cfi', 'lsda'))) == 0
    assert image.ends[0x3b5e360] == 0x3b5e6a3
    assert image.at(0x3b5e51b, 1) == b'\xe8' and image.operand(0x3b5e51b, 1) == A
    fields, t = rec['relocations'], image.body(A)
    m = R.compare(blob, t, fields)
    assert m == doc['result'] and m['relocation_qualified'] and doc['target'] == R.digest(t)
    print(hex(A), hex(fr['fde']), N, 'raw', m['raw_equal_bytes'], 'fixed', m['non_relocation_bytes'])
    assert Counter(q['kind'] for q in fields) == {2: 92, 4: 117, 9: 47}
    assert all(q['width'] == 4 and q['addend'] == (image.operand(A, q['offset']) - 0x7ad868 - 4
               if q['offset'] in TABLES else -4) for q in fields)
    calls = {h['off']: h for h in doc['calls']}
    assert len(calls) == 175 and len(doc['data']) == 27
    cursor = 0x7ad868
    for off, length in TABLES.items():
        assert image.operand(A, off) == cursor
        cursor += length * 4
    assert cursor == 0x7ad9d4
    totals, destinations, names = Counter(), Counter(), set()
    methods = set()
    for q, (k, v) in zip(fields, rec['refers'], strict=True):
        p = q['offset']
        d = image.operand(A, p)
        if k == 'table':
            assert len(v) == TABLES[p] and all(0 <= i < N for i in v)
            assert not R.refers(image, A, p, ('table', v[::-1]))
            print('table', hex(d), len(v), v)
        elif k == 'strings' and p < 7000:
            names.add(bytes.fromhex(v[0]).decode())
        elif k == 'data':
            row = doc['data'][str(p)]
            if d == 0x6473fa0:
                raw, source, line, col = row
                assert image.at(d, 24).hex() == raw and (line, col) == (1716, 31)
                assert image.at(image.pointers[d], len(source)) == source.encode() and len(source) == 61
                continue
            raw, sym, body, reloc, refs = row
            assert image.at(d, 32).hex() == raw and 'Expected$GT$3fmt' in sym
            dest = image.pointers[d+24]
            assert METHODS[d] == dest
            assert R.compare(bytes.fromhex(body), image.body(dest), reloc)['relocation_qualified']
            for field, what in zip(reloc, refs, strict=True):
                assert R.refers(image, dest, field['offset'], what) is not False
            methods.add(d)
        elif k == 'symbol':
            h = calls[p]
            assert h['address'] == d and h['name'] == v
            assert h['dest'] == (image.pointers.get(d, d) if q['kind'] == 9 else d)
            if q['kind'] == 4:
                assert blob[p-1] == 0xe8
            if q['kind'] == 2:
                assert d == 0x46dd7f0 and 'Display' in v
            if 'extent' in h:
                y = image.body(h['dest'])
                assert len(y) == h['extent'] and R.digest(y) == h['target']
            totals['uncompared' if 'size' not in h else 'size gap' if h['size'] != h['extent']
                   else 'fixed gap' if h['differences'] else 'fixed equal'] += 1
            destinations[h['dest']] += 1
    assert methods == METHODS.keys()
    assert names == {f'struct variant UserOutcomeAction::{name} with {n} elements' for name, n in
                     [('SplitOutcome', 2), ('MergeOutcome', 2), ('MergeQuestion', 2), ('NegateOutcome', 3)]}
    print(sorted(names))
    assert destinations[0x46f32c0] == 11 and destinations[0x3a9d1f0] == 10 and destinations[0x3a9c8b0] == 4
    print('symbol sites', dict(totals))
    print('targets', {hex(a): n for a, n in destinations.items()})
    # The last four bytes are a GOT operand. A change there affects raw
    # comparison only, unlike a change to the preceding instruction.
    changed = bytearray(blob)
    changed[-1] ^= 1
    assert fields[-1]['offset'] == N - 4 and fields[-1]['kind'] == 9
    assert R.compare(changed, t, fields)['relocation_qualified']
    assert not U.same_text(blob[:-1], bytes(N), t)
    for i in (0, 49, 452, 3330, 1781, 3117, fields[-1]['offset']-1):
        bad = bytearray(blob)
        bad[i] ^= 1
        assert not R.compare(bad, t, fields)['relocation_qualified']
    print('caller, unwind, data, tables, methods, extent and corruption controls passed')


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-user-outcome-json-"
    readers = [r for r in R.unpack(doc) if r["start"] == A]
    assert R.register(image, readers) == (1, N)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
