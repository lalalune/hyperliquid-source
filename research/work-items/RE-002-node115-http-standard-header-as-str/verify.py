"""Re-derive the claims of RE-002-node115-http-standard-header-as-str from the pinned node #115 binary.

Offline and static: the ELF is read, never executed. `--rebuild` also compiles probe/lib.rs with build.sh
(rustc 1.95.0, nothing is run) and checks the object against bodies.bin, records.json and the #115 data.

1. The five #115 functions are complete 30-byte .text FDEs with one instruction sequence: two RIP-relative LEAs
   of a length table and a relative offset table, indexed by the u8 in dil.
2. bodies.bin, the compiled `StandardHeader::as_str` of probe/lib.rs, equals each of them outside the two LEA
   displacement fields (byte_progress.compare, two PC32 rows).
3. At each copy the length table holds the 81 lengths and the relative table the 81 strings of probe/lib.rs, in
   variant order; the relative table starts 81 * 8 bytes after the length table.
4. Controls: every one-bit flip outside the two fields, the two rows moved by one byte, every adjacent swap of two
   different strings, and the registered absolute-table `as_str` body at 0x2e768f0 are all rejected.
5. The registry shard holds exactly these five windows with this source, relocation rows and target digests.
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/byte-windows/dep-vendored-http-header-as-str.json'
PREFIX = 'node115-http-header-as-str-'
COPIES = (0x177e6a0, 0x2e542f0, 0x2e5a4d0, 0x2e69e40, 0x2e97c40)
ABSOLUTE = 0x2e768f0          # registered `as_str` of another build: absolute pointer tables
SIZE, N = 30, 81
FIELDS = (3, 18)              # disp32 of `lea len_table(%rip),%rax` and `lea rel_table(%rip),%rsi`


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self):
        self.raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        require(sha(self.raw) == SHA, 'node #115 digest')
        self.secs = [s for s in sections(self.raw) if s['address'] and s['type'] != 8]
        self.frames = {f['start']: f['end'] for f in fde_extents(self.raw)[1] if f['section'] == '.text'}

    def read(self, va, n):
        for s in self.secs:
            if s['address'] <= va and va + n <= s['address'] + s['size']:
                o = s['offset'] + va - s['address']
                return self.raw[o:o + n]
        return None

    def name(self, va):
        return next((s['name'] for s in self.secs if s['address'] <= va < s['address'] + s['size']), None)


def names():
    out = re.findall(r'=> "([^"]*)",', (HERE / 'probe/lib.rs').read_text())
    require(len(out) == N and len(set(out)) == N, 'probe/lib.rs names 81 distinct strings')
    return out


def targets(im, va):
    """Destinations of the two LEA fields of the copy at va."""
    b = im.read(va, SIZE)
    return [va + o + 4 + struct.unpack_from('<i', b, o)[0] for o in FIELDS]


def table_error(im, va, strs):
    """None when the copy's tables hold strs in order, else the first disagreement."""
    lens, rel = targets(im, va)
    if rel != lens + 8 * len(strs):
        return f'relative table {rel:#x} is not {8 * len(strs)} bytes after the length table {lens:#x}'
    for i, s in enumerate(strs):
        n, = struct.unpack('<Q', im.read(lens + 8 * i, 8))
        d, = struct.unpack('<i', im.read(rel + 4 * i, 4))
        if n != len(s) or im.read(rel + d, n) != s.encode():
            return f'entry {i} at {va:#x} is not {s!r}'
    return None


# --- relocatable object (only for --rebuild) ---------------------------------------------------------------------
def obj_parse(d):
    shoff, = struct.unpack_from('<Q', d, 40)
    es, n, stri = struct.unpack_from('<HHH', d, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * es) for i in range(n)]
    sstr = sh[stri][4]
    secname = [d[sstr + s[0]:d.index(b'\0', sstr + s[0])].decode() for s in sh]
    st = next(s for s in sh if s[1] == 2)
    strtab = sh[st[6]][4]
    syms = []
    for i in range(st[5] // 24):
        nm, info, _, shndx, val, size = struct.unpack_from('<IBBHQQ', d, st[4] + 24 * i)
        syms.append((d[strtab + nm:d.index(b'\0', strtab + nm)].decode(), info & 15, shndx, val, size))
    rel = {}
    for s in sh:
        if s[1] == 4:
            rel[s[7]] = [(o, i & 0xffffffff, i >> 32, a)
                         for o, i, a in (struct.unpack_from('<QQq', d, p) for p in range(s[4], s[4] + s[5], 24))]
    data = [d[s[4]:s[4] + s[5]] if s[1] != 8 else bytes(s[5]) for s in sh]
    return secname, syms, rel, data


def rebuild(im, body, rows, strs):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as out:
        subprocess.run(['bash', str(HERE / 'build.sh'), out], check=True)
        secname, syms, rel, data = obj_parse((Path(out) / 'probe.o').read_bytes())
    fn = [s for s in syms if s[1] == 2 and 'StandardHeader6as_str' in s[0]]
    require(len(fn) == 1, 'one compiled as_str')
    _, _, sx, val, size = fn[0]
    require(data[sx][val:val + size] == body, 'rebuilt as_str equals bodies.bin')
    rs = sorted(rel.get(sx, []))
    require([(o, t, a) for o, t, _, a in rs] == [(r['offset'], r['kind'], r['addend']) for r in rows],
            'rebuilt relocations equal records.json rows')
    # The two fields name the two switch tables; compare them with the #115 tables of every copy.
    tabs = []
    for o, _, s, a in rs:
        _, _, tsx, tval, _ = syms[s]
        tabs.append((tsx, tval + a + 4))
    (lsx, loff), (rsx, roff) = tabs
    lens = data[lsx][loff:loff + 8 * N]
    require([struct.unpack_from('<Q', lens, 8 * i)[0] for i in range(N)] == [len(s) for s in strs],
            'rebuilt length table holds the probe string lengths')
    entries = {o - roff: (s, a) for o, t, s, a in rel.get(rsx, []) if t == 2}
    require(sorted(entries) == [4 * i for i in range(N)], 'rebuilt relative table has 81 PC32 entries')
    for i, want in enumerate(strs):
        s, a = entries[4 * i]
        _, _, ssx, sval, _ = syms[s]
        # The entry is string - table. As a PC32 at table + 4i it is S + A - (table + 4i), so string = S + A - 4i.
        at = sval + a - 4 * i
        require(data[ssx][at:at + len(want)] == want.encode(), f'rebuilt relative entry {i} names {want!r}')
    for va in COPIES:
        lt, _ = targets(im, va)
        require(im.read(lt, 8 * N) == lens, f'rebuilt length table equals the #115 table of {va:#x}')
    print(f'rebuild: body {sha(body)[:16]} and 2 rows reproduced; tables: 81 lengths equal to all 5 #115 tables, '
          '81 relative entries name the probe strings')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--rebuild', action='store_true', help='also compile probe/lib.rs (rustc 1.95.0) and compare')
    args = ap.parse_args()
    im = Image()
    rec = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    strs = names()
    require(rec['strings'] == strs, 'records.json strings equal probe/lib.rs')
    body = (HERE / 'bodies.bin').read_bytes()
    require(len(body) == SIZE and sha(body) == rec['body_sha256'], 'bodies.bin digest')
    rows = rec['relocations']
    require([r['offset'] for r in rows] == list(FIELDS) and all(r['kind'] == 2 and r['addend'] == -4 for r in rows),
            'two PC32 rows at 3 and 18')

    # 1-3: extents, bytes, tables.
    total = raw = 0
    for k, va in enumerate(COPIES):
        require(im.frames.get(va) == va + SIZE, f'{va:#x} is a complete {SIZE}-byte FDE')
        t = im.read(va, SIZE)
        c = compare(body, t, rows)
        require(c['relocation_qualified'] and c['non_relocation_bytes'] == 22, f'{va:#x} equals bodies.bin outside 2 fields')
        err = table_error(im, va, strs)
        require(err is None, err or '')
        r = rec['records'][k]
        require(r['start'] == va and r['end'] == va + SIZE and r['target_body_sha256'] == sha(t), f'record {k}')
        require(r['tables'] == [hex(x) for x in targets(im, va)] and r['raw_equal_bytes'] == c['raw_equal_bytes'],
                f'record {k} tables and counts')
        total += SIZE
        raw += c['raw_equal_bytes']
        lens, rel = targets(im, va)
        print(f'{va:#x}: 22/22 bytes outside fields equal, raw-equal {c["raw_equal_bytes"]}/30; tables {lens:#x} '
              f'({im.name(lens)}) and {rel:#x}: 81 lengths and 81 strings equal the probe')

    # 4: controls.
    flips = shifted = swaps = 0
    field = {o + i for o in FIELDS for i in range(4)}
    for va in COPIES:
        t = im.read(va, SIZE)
        for o in range(SIZE):
            if o in field:
                continue
            for bit in range(8):
                m = bytearray(body)
                m[o] ^= 1 << bit
                require(not compare(bytes(m), t, rows)['relocation_qualified'], f'flip {o}.{bit} rejected')
                flips += 1
        moved = [dict(r, offset=r['offset'] + 1) for r in rows]
        try:
            ok = compare(body, t, moved)['relocation_qualified']
        except SystemExit:
            raise
        except Exception:
            ok = False
        require(not ok, 'rows moved by one byte rejected')
        shifted += 1
        for i in range(N - 1):
            s = list(strs)
            s[i], s[i + 1] = s[i + 1], s[i]
            require(table_error(im, va, s) is not None, f'swap {i} rejected')
            swaps += 1
    require(im.frames.get(ABSOLUTE) == ABSOLUTE + SIZE, 'absolute-table as_str is a 30-byte FDE')
    require(not compare(body, im.read(ABSOLUTE, SIZE), rows)['relocation_qualified'],
            'the absolute-table as_str of another build does not match the probe body')
    print(f'controls rejected: {flips} one-bit flips, {shifted} moved row pairs, {swaps} string swaps, '
          f'and the absolute-table body at {ABSOLUTE:#x}')

    # 5: registry.
    reg = load_registry(ROOT)
    mine = sorted((w for w in reg['windows'] if w['id'].startswith(PREFIX)), key=lambda w: w['start'])
    require([w['start'] for w in mine] == list(COPIES), 'shard holds the five windows')
    for k, w in enumerate(mine):
        t = im.read(w['start'], SIZE)
        require(w['end'] == w['start'] + SIZE and w['target_body_sha256'] == sha(t), w['id'] + ' extent and digest')
        require(w['source'] == {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': 0, 'length': SIZE,
                                'body_sha256': sha(body)}, w['id'] + ' source')
        require(w['relocations'] == {'path': f'{REL}/records.json', 'pointer': ['relocations']}, w['id'] + ' rows')
        require(w['evidence'] == f'{REL}/records.json', w['id'] + ' evidence')
    others = [w for w in reg['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)
              and any(w['start'] < va + SIZE and va < w['end'] for va in COPIES)]
    require(not others, 'no other window overlaps: ' + ', '.join(w['id'] for w in others))
    print(f'registry: 5 windows, {total} bytes, {raw} raw-equal; no overlapping window')

    if args.rebuild:
        rebuild(im, body, rows, strs)
    print('OK')


if __name__ == '__main__':
    main()
