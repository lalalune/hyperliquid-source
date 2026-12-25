#!/usr/bin/env python3
"""Two complete node #115 functions against the compiled bodies of registered windows with the same code. Static only.

  verify.py              recheck bodies.bin, records.json and the shard against the target and the pinned compiled bodies
  verify.py --self-test  the same, plus the negative controls
  verify.py --write      write bodies.bin, records.json and the shard
"""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-exact-copy-registration'))
import search as lib  # noqa: E402

REL = 'research/work-items/' + HERE.name
SHARD = ROOT / 'research/byte-windows/fp-foundation-alt-dec25-instance-copies.json'
SITES = json.loads((HERE / 'sites.json').read_text())
KEYS = ('offset', 'width', 'kind', 'addend', 'relaxation')


class Failed(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Failed(why)


def unwind(im, start):
    """CIE and FDE instructions and the exception table of a function, without its own addresses."""
    if not hasattr(im, 'cfi'):
        from io import BytesIO
        from elftools.elf.elffile import ELFFile
        im.elf = ELFFile(BytesIO((ROOT / 'artifacts/node/115/hl-node').read_bytes()))
        im.cfi = {e['initial_location']: e for e in im.elf.get_dwarf_info().EH_CFI_entries() if hasattr(e, 'cie') and e.cie}
    e = im.cfi[start]
    code = [(i.opcode, i.args) for i in e.cie.instructions + e.instructions]
    return code, lsda(im, e.lsda_pointer) if e.lsda_pointer else None


def lsda(im, at):
    """The call-site table and action table of an exception table with a ULEB call-site encoding."""
    def uleb(p):
        value = shift = 0
        while True:
            b = im.read(p, 1)[0]
            p, value, shift = p + 1, value | (b & 127) << shift, shift + 7
            if b < 128:
                return value, p
    p = at
    need(im.read(p, 1) == b'\xff', 'landing pad base')
    types, p = im.read(p + 1, 1)[0], p + 2
    if types != 255:
        _, p = uleb(p)
    need(im.read(p, 1) == b'\x01', 'call-site encoding')
    size, p = uleb(p + 1)
    return types, im.read(p, size)


def record(im, cmp, src, site, offset):
    a, b, twin = int(site['twin_start'], 16), int(site['start'], 16), site['twin']
    n = im.frames[b] - b
    need(im.frames[a] - a == n and twin['end'] - twin['start'] == n and twin['start'] == a, 'extent')
    (left, refs, whole), (right, copies, complete) = im.refs(a), im.refs(b)
    need(whole and complete and left == right and [r[:2] for r in refs] == [r[:2] for r in copies], 'decoded code differs')
    need(lib.sha(im.read(a, n)) == twin['target_body_sha256'], 'twin digest')
    compiled, rows = src.body(twin), lib.fields(im, a, src.relocations(twin))
    need(lib.qualifies(compiled, im, a, rows)[0], 'the registered window is not a match')
    need(unwind(im, a) == unwind(im, b), 'unwind program or exception table differs')
    row = {'start': b, 'end': b + n, 'twin': twin['id'], 'twin_start': a, 'compiled_body_sha256': lib.sha(compiled),
           'target_body_sha256': lib.sha(im.read(b, n)), 'relocations': [{k: r[k] for k in KEYS if k in r} for r in rows],
           'referents': [[o, k, x, y] for (o, k, x, _), (_, _, y, _) in zip(refs, copies)]}
    row['differing_fields'] = [list(d) for d in lib.differences(im, cmp, a, b)]
    need(row['differing_fields'] == site['differing_fields'], 'differing referents')
    body, row['filled_fields'] = lib.placed(im, row, compiled)
    need(not set(row['filled_fields']) & {d[0] for d in row['differing_fields']}, 'a differing field was filled')
    result = lib.compare(body, im.read(b, n), row['relocations'])
    need(result['relocation_qualified'], 'code differs outside operands')
    row.update(source_offset=offset, source_body_sha256=lib.sha(body),
               **{k: result[k] for k in ('raw_equal_bytes', 'relocation_bytes')})
    return body, row


def window(site, row, i):
    return {'id': 'node115-fa-dec25-instance-%x' % row['start'], 'component': site['component'], 'target': 'node115',
            **({'dependency': site['dependency']} if 'dependency' in site else {}),
            'label': '%s (%#x)' % (site['label'], row['start']), 'start': row['start'], 'end': row['end'],
            'target_body_sha256': row['target_body_sha256'],
            'source': {'path': REL + '/bodies.bin', 'encoding': 'binary', 'offset': row['source_offset'],
                       'length': row['end'] - row['start'], 'body_sha256': row['source_body_sha256']},
            'source_kind': lib.KIND['differing'] + (lib.FILLED if row['filled_fields'] else ''),
            'boundary_basis': 'Complete #115 FDE with the decoded code, unwind program and exception table of the registered window',
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['records', i, 'relocations']}}


def build(im):
    cmp, src, bodies, rows = lib.Compare(im), lib.Sources(), b'', []
    for site in SITES:
        body, row = record(im, cmp, src, site, len(bodies))
        bodies += body
        rows.append(row)
    windows = [window(s, r, i) for i, (s, r) in enumerate(zip(SITES, rows))]
    return bodies, rows, windows


def controls(im, bodies, rows):
    """Every corrupted input must be rejected."""
    count = 0
    for r in rows:
        n, native = r['end'] - r['start'], im.read(r['start'], r['end'] - r['start'])
        body = bodies[r['source_offset']:r['source_offset'] + n]
        taken = {i for f in r['relocations'] for i in range(f['offset'], f['offset'] + 4)}
        for i in set(range(n)) - taken:
            bad = bytearray(body)
            bad[i] ^= 1 << i % 8
            need(not lib.compare(bytes(bad), native, r['relocations'])['relocation_qualified'], 'control: code byte')
            count += 1
        for o in r['filled_fields']:
            bad = bytearray(body)
            struct.pack_into('<i', bad, o, struct.unpack_from('<i', body, o)[0] + 8)
            need(lib.compare(bytes(bad), native, r['relocations'])['raw_equal_bytes'] < r['raw_equal_bytes'], 'control: operand')
            count += 1
        for o, _, _ in r['differing_fields']:
            rest = [f for f in r['relocations'] if f['offset'] != o]
            need(not lib.compare(body, native, rest)['relocation_qualified'], 'control: omitted field')
            count += 1
    return count


def dump(rows, windows):
    text = json.dumps({'target_sha256': lib.SHA, 'records': rows}, indent=1) + '\n'
    return text, json.dumps({'schema_version': 1, 'windows': windows}, indent=1) + '\n'


def main():
    im = lib.Image()
    bodies, rows, windows = build(im)
    records, shard = dump(rows, windows)
    if '--write' in sys.argv:
        (HERE / 'bodies.bin').write_bytes(bodies)
        (HERE / 'records.json').write_text(records)
        SHARD.write_text(shard)
    need((HERE / 'bodies.bin').read_bytes() == bodies and (HERE / 'records.json').read_text() == records, 'packet files')
    need(SHARD.read_text() == shard, 'shard')
    for r in rows:
        print('%#x %d bytes, %d raw-equal, code of %#x, %d of %d referents differ' % (
            r['start'], r['end'] - r['start'], r['raw_equal_bytes'], r['twin_start'], len(r['differing_fields']), len(r['referents'])))
    if '--self-test' in sys.argv:
        print('controls rejected:', controls(im, bodies, rows))


if __name__ == '__main__':
    try:
        main()
    except Failed as error:
        sys.exit('FAILED: %s' % error)
