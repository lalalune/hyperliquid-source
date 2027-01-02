#!/usr/bin/env python3
"""RE-004: compare three node #115 fee bodies (0x3c1a250, 0x3c1a3f0, 0x3c18260) with an independent rustc 1.95.0 rebuild.

Default mode replays bodies.bin/windows.json against the authenticated target.
--build recompiles harness/ offline (locked) and requires the fresh object to reproduce bodies.bin and the relocation records.
--write regenerates bodies.bin and windows.json from a fresh build.
"""
import argparse, hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOWS = [
    ('node115-fee-credit-secondary-3c1a250', 'FeeTracker::credit_fee_secondary', 'credit_fee_secondary', 0x3c1a250, 0x3c1a3eb),
    ('node115-fee-credit-extra-3c1a3f0', 'FeeTracker::credit_fee_extra', 'credit_fee_extra', 0x3c1a3f0, 0x3c1a50b),
    ('node115-fee-user-state-3c18260', 'FeeTracker::user_fee_state', 'user_fee_state', 0x3c18260, 0x3c18389),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, msg):
    if not ok:
        raise SystemExit('FAIL: ' + msg)


def target_image():
    data = TARGET.read_bytes()
    need(sha(data) == TARGET_SHA256, 'target digest')
    return data


def va_to_off(img, va):
    phoff, = struct.unpack_from('<Q', img, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', img, 0x36)
    for i in range(phnum):
        p_type, _flags, off, vaddr, _pa, filesz = struct.unpack_from('<IIQQQQ', img, phoff + i * phentsize)
        if p_type == 1 and vaddr <= va < vaddr + filesz:
            return off + va - vaddr
    raise SystemExit('FAIL: unmapped VA ' + hex(va))


def target_bytes(img, start, end):
    o = va_to_off(img, start)
    return img[o:o + end - start]


def build():
    tmp = tempfile.mkdtemp(prefix='fee-credit-115-')
    env = dict(os.environ, CARGO_TARGET_DIR=tmp)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-p', 'fee_credit_115',
                    '--', '--emit=obj'], cwd=PACKET / 'harness', env=env, check=True)
    objs = sorted((Path(tmp) / 'release/deps').glob('fee_credit_115-*.o'))
    need(len(objs) == 1, 'one harness object')
    return objs[0]


def symname(e, sym):
    if sym.name:
        return sym.name
    return e.get_section(sym['st_shndx']).name


def extract(obj):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = {}
    with open(obj, 'rb') as f:
        e = ELFFile(f)
        syms = list(e.get_section_by_name('.symtab').iter_symbols())
        for wid, _label, needle, start, end in WINDOWS:
            hits = [s for s in syms if s['st_info']['type'] == 'STT_FUNC' and ('10FeeTracker%d%s17h' % (len(needle), needle)) in s.name]
            need(len(hits) == 1, 'unique symbol ' + needle)
            s = hits[0]
            sec = e.get_section(s['st_shndx'])
            body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
            rels = []
            for rs in e.iter_sections():
                if isinstance(rs, RelocationSection) and rs['sh_info'] == s['st_shndx']:
                    st = e.get_section(rs['sh_link'])
                    for r in rs.iter_relocations():
                        off = r['r_offset'] - s['st_value']
                        if 0 <= off < len(body):
                            rels.append(dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                                             symbol=symname(e, st.get_symbol(r['r_info_sym']))))
            out[wid] = (s.name, body, sorted(rels, key=lambda r: r['offset']))
    return out


def destination(img, start, body, rel):
    """Resolve the target's PC-relative field at a relocated offset (observation only)."""
    tb = target_bytes(img, start, start + len(body))
    if not 1 <= rel['offset'] <= len(tb) - 4:
        raise ValueError('field extent')
    disp, = struct.unpack_from('<i', tb, rel['offset'])
    nxt = start + rel['offset'] + 4
    op = tb[rel['offset'] - 2:rel['offset']]
    if tb[rel['offset'] - 1] == 0xe8:
        return 'call 0x%x' % (nxt + disp)
    if op == bytes((0xff, 0x15)):
        slot = nxt + disp
        return 'call [GOT 0x%x]' % slot
    return 'rip 0x%x' % (nxt + disp)


def check(img, records, bodies):
    total = 0
    for w in records['windows']:
        body = bodies[w['source_offset']:w['source_offset'] + w['length']]
        need(sha(body) == w['body_sha256'], 'body digest ' + w['id'])
        tgt = target_bytes(img, int(w['start'], 16), int(w['end'], 16))
        need(sha(tgt) == w['target_body_sha256'] and len(tgt) == len(body), 'target extent ' + w['id'])
        r = compare(body, tgt, w['relocations'])
        need(r['relocation_qualified'] and not r['raw_equal'], 'relocation-qualified, not raw-equal ' + w['id'])
        for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'equal_non_relocation_bytes'):
            need(r[k] == w['comparison'][k], 'recorded %s %s' % (k, w['id']))
        for rel in w['relocations']:
            need(destination(img, int(w['start'], 16), body, rel) == rel['target_field'], 'target field ' + w['id'])
        masked = set()
        for rel in w['relocations']:
            masked |= set(range(rel['offset'], rel['offset'] + 4))
        caught = 0
        for i in range(len(body)):
            if i in masked:
                continue
            bad = bytearray(body); bad[i] ^= 1
            if not compare(bytes(bad), tgt, w['relocations'])['relocation_qualified']:
                caught += 1
        need(caught == len(body) - len(masked), 'every unmasked byte flip is detected ' + w['id'])
        total += caught
    ws = records['windows']
    for a in ws:
        for b in ws:
            if a is b:
                continue
            bb = bodies[b['source_offset']:b['source_offset'] + b['length']]
            need(not compare(bb, target_bytes(img, int(a['start'], 16), int(a['start'], 16) + len(bb)), b['relocations'])['relocation_qualified'],
                 'swapped body control fails %s at %s' % (b['id'], a['id']))
    return total


def cfi_rows(path, start, end):
    """Decoded CFA/register rule rows of the one FDE covering [start, end), offsets made relative."""
    out = subprocess.run(['readelf', '-wF', str(path)], capture_output=True, text=True, check=True).stdout
    want = 'pc=%016x..%016x' % (start, end)
    blocks = [b for b in out.split(chr(10) + chr(10)) if want in b]
    need(len(blocks) == 1, 'one FDE %s' % want)
    lines = blocks[0].strip().splitlines()
    length = lines[0].split()[1]
    rows = []
    for ln in lines[2:]:
        f = ln.split()
        rows.append([hex(int(f[0], 16) - start)] + f[1:])
    return length, rows


def unwind(obj, records):
    """Compare the rebuilt object's FDE row tables with the target's (observation: same length, same rows)."""
    got = extract(obj)
    for w in records['windows']:
        start, end = int(w['start'], 16), int(w['end'], 16)
        t = cfi_rows(TARGET, start, end)
        m = cfi_rows(obj, 0, w['length'])
        need(t == m, 'unwind rows ' + w['id'])
        print('%s unwind: FDE length %s, %d CFA rows equal' % (w['id'], t[0], len(t[1])))
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = target_image()
    if args.write:
        got = extract(build())
        bodies, ws = b'', []
        for wid, label, _n, start, end in WINDOWS:
            name, body, rels = got[wid]
            tgt = target_bytes(img, start, end)
            for rel in rels:
                rel['target_field'] = destination(img, start, body, rel)
            r = compare(body, tgt, rels)
            need(r['relocation_qualified'], 'fresh build matches ' + wid)
            ws.append(dict(id=wid, label=label, symbol=name, start=hex(start), end=hex(end), length=len(body),
                           source_offset=len(bodies), body_sha256=sha(body), target_body_sha256=sha(tgt),
                           relocations=rels, comparison={k: r[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes',
                                                                           'equal_non_relocation_bytes', 'raw_difference_offsets')}))
            bodies += body
        (PACKET / 'bodies.bin').write_bytes(bodies)
        rec = dict(schema_version=1, work_item='RE-004-node115-fee-credit-identity', component='fees',
                   target=dict(path='artifacts/node/115/hl-node', sha256=TARGET_SHA256),
                   compiler='rustc 1.95.0 (59807616e 2026-04-14), cargo rustc --release --offline --locked -- --emit=obj; opt-level=3, overflow-checks=true, codegen-units default, no LTO',
                   windows=ws)
        (PACKET / 'windows.json').write_text(json.dumps(rec, indent=1) + chr(10))
    records = json.loads((PACKET / 'windows.json').read_text())
    bodies = (PACKET / 'bodies.bin').read_bytes()
    if args.build:
        obj = build()
        got = unwind(obj, records)
        for w in records['windows']:
            _name, body, rels = got[w['id']]
            need(sha(body) == w['body_sha256'], 'fresh build reproduces ' + w['id'])
            need([(r['offset'], r['kind'], r['addend']) for r in rels] ==
                 [(r['offset'], r['kind'], r['addend']) for r in w['relocations']], 'fresh relocations ' + w['id'])
    flips = check(img, records, bodies)
    for w in records['windows']:
        c = w['comparison']
        print('%s %s..%s %d B raw-equal %d relocation-masked %d non-relocation equal %d/%d' % (
            w['id'], w['start'], w['end'], c['bytes'], c['raw_equal_bytes'], c['relocation_bytes'],
            c['equal_non_relocation_bytes'], c['bytes'] - c['relocation_bytes']))
    print('controls: %d single-byte flips detected; swapped bodies rejected' % flips)
    print('OK')


if __name__ == '__main__':
    main()
