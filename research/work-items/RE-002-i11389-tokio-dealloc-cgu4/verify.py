"""Re-derive the RE-002-i11389-tokio-dealloc-cgu4 claims from the pinned node #115 binary and committed files.

Checks, without rebuilding and without executing the captured binary:
  1. target identity (SHA-256 of artifacts/node/115/hl-node);
  2. per record: target body digest, relocation-qualified comparison with the committed compiled body, raw-equal
     byte count, every GOT field resolving to an allowed slot and every local call to its recorded address;
  3. controls: the replaced candidate is not relocation-qualified; every compiled body with another trailer layout
     (hooks offset / cell size) is rejected by each window; a one-byte change of the trailer displacement is rejected;
  4. registry: the registered row for each record points at this packet's body and record, with prior_candidate kept.
Run from the repository root: python3 research/work-items/RE-002-i11389-tokio-dealloc-cgu4/verify.py
"""
import hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry  # noqa: E402

HERE = Path('research/work-items/RE-002-i11389-tokio-dealloc-cgu4')
ELF = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
ROLE_KINDS = {'Arc::drop_slow', '_rjem_sdallocx', '_Unwind_Resume', 'panic_in_cleanup'}


def main():
    B = ELF.read_bytes()
    assert hashlib.sha256(B).hexdigest() == SHA, 'target identity'
    def rd(va, n): return B[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
    doc = json.loads((HERE / 'census.json').read_text())
    assert doc['target_sha256'] == SHA and doc['captured_binary_executed'] is False
    allowed = {k: {int(x, 16) for x in v} for k, v in doc['allowed_got_slots'].items()}
    by_sym = {b['symbol']: b for b in bodies}
    for b in bodies:
        assert hashlib.sha256(blob[b['offset']:b['offset'] + b['length']]).hexdigest() == b['body_sha256'], b['symbol']
    reg = {w['id']: w for w in load_registry('.')['windows']}
    n_ok = n_layout_rejects = n_mut = 0
    raw = 0
    for i, r in enumerate(doc['records']):
        s, e = r['start'], r['end']; n = e - s; T = rd(s, n)
        assert hashlib.sha256(T).hexdigest() == r['target_body_sha256'], hex(s)
        b = by_sym[r['body']]; src = blob[b['offset']:b['offset'] + n]
        assert b['offset'] == r['source_offset'] and b['body_sha256'] == r['source_body_sha256'] and b['length'] == n
        res = compare(src, T, r['relocations'])
        assert res['relocation_qualified'] and res['raw_equal_bytes'] == r['comparison']['raw_equal_bytes'], hex(s)
        raw += res['raw_equal_bytes']
        for rel, d in zip(r['relocations'], r['relocation_destinations']):
            assert rel['offset'] == d['offset']
            P = s + rel['offset']; v, = struct.unpack('<i', rd(P, 4)); va = P + v - rel['addend']
            assert hex(va) == d['va'], (hex(s), d)
            if d['bound']:
                assert d['role'] in ROLE_KINDS and va in allowed[d['role']], (hex(s), d)
            else:
                assert rel['kind'] == 4 and d['role'] == 'local call', (hex(s), d)
        # control: other trailer layouts are rejected
        for o in bodies:
            if o['length'] != n or (o['hooks_offset'], o['cell_size']) == (b['hooks_offset'], b['cell_size']): continue
            assert not compare(blob[o['offset']:o['offset'] + n], T, o['relocations'])['relocation_qualified'], (hex(s), o['symbol'])
            n_layout_rejects += 1
        # control: one changed byte at the hooks displacement is rejected
        disp = r['hooks_offset'].to_bytes(4, 'little')
        at = src.find(disp)
        assert at >= 0
        mutated = bytearray(src); mutated[at] ^= 0x08
        assert not compare(bytes(mutated), T, r['relocations'])['relocation_qualified'], hex(s)
        n_mut += 1
        # control: the replaced candidate stays partial
        if r['replaces']:
            row = reg[r['id']]
            assert row['evidence'] == str(HERE / 'census.json') and row['source']['offset'] == r['source_offset'], r['id']
            assert row['source']['body_sha256'] == r['source_body_sha256'] and row['relocations']['pointer'] == ['records', i, 'relocations']
            old = row['prior_candidate']
            assert old['source']['body_sha256'] == r['replaces']['source_body_sha256'], r['id']
            osrc = Path(old['source']['path']).read_bytes()
            osrc = osrc[old['source']['offset']:old['source']['offset'] + n]
            orels = json.loads(Path(old['relocations']['path']).read_text())
            for p in old['relocations']['pointer']: orels = orels[p]
            ores = compare(osrc, T, orels)
            assert not ores['relocation_qualified'], r['id']
            assert ores['non_relocation_bytes'] - ores['equal_non_relocation_bytes'] == r['replaces']['non_relocation_differences']
        n_ok += 1
    s = doc['summary']
    assert n_ok == s['windows'] and raw == s['raw_equal_bytes'] and sum(r['end'] - r['start'] for r in doc['records']) == s['bytes']
    print(json.dumps({'records_verified': n_ok, 'bytes': s['bytes'], 'raw_equal_bytes': raw,
                      'layout_control_rejections': n_layout_rejects, 'mutation_rejections': n_mut,
                      'replaced_candidates_still_partial': sum(1 for r in doc['records'] if r['replaces'])}, sort_keys=True))


if __name__ == '__main__':
    main()
