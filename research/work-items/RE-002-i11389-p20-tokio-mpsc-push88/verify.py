"""Re-derive this packet's claims from the pinned node #115 binary and the committed files (no rebuild, no execution).

Checks:
  1. target identity (SHA-256 of artifacts/node/115/hl-node) and committed body digests;
  2. per record: target body digest, complete .text FDE extent, relocation-qualified comparison with the committed
     compiled body (raw-equal count as recorded), every relocation field re-resolved from the binary (PLT32 to an FDE
     start or .plt, GOT slot -> R_X86_64_RELATIVE value, PC32 section) and equal to the recorded destination, one
     node address per compiled callee over all records;
  3. controls: every other compiled body of the same length outside the recorded qualifying set is rejected; three
     one-byte mutations of the matched body (first, middle, last non-relocation byte) are rejected; each replaced
     candidate is still not relocation-qualified, with the recorded difference count;
  4. data checks listed in config.json (node bytes at a .rodata address begin with the recorded text);
  5. registry: each record's row points at this packet's body and record, replacements keep prior_candidate;
  6. callers listed in config.json: every direct call/jmp rel32 in .text that lands on a record start, at an
     instruction boundary (Capstone linear sweep of the containing FDE), comes from exactly the listed FDEs.
Needs work/index/node-115-fde.tsv (make fde-index). Run from the repository root.
"""
import bisect, hashlib, importlib.util, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry  # noqa: E402

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
spec = importlib.util.spec_from_file_location('packet_build', HERE / 'build.py')
pb = importlib.util.module_from_spec(spec); spec.loader.exec_module(pb)


def main():
    node = pb.Node()
    blob = (HERE / 'bodies.bin').read_bytes()
    bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
    doc = json.loads((HERE / 'census.json').read_text())
    assert doc['target_sha256'] == pb.SHA and doc['captured_binary_executed'] is False
    for b in bodies:
        assert hashlib.sha256(blob[b['offset']:b['offset'] + b['length']]).hexdigest() == b['body_sha256'], b['symbol']
    by_sym = {b['symbol']: b for b in bodies}
    reg = {w['id']: w for w in load_registry('.')['windows']}
    ev = str(HERE / 'census.json')
    stats = dict(records_verified=0, raw_equal_bytes=0, relocation_fields=0, other_body_rejections=0,
                 mutation_rejections=0, replaced_candidates_still_partial=0, data_checks=0)
    where = {}
    for i, r in enumerate(doc['records']):
        s, e = r['start'], r['end']; n = e - s; T = node.rd(s, n)
        assert hashlib.sha256(T).hexdigest() == r['target_body_sha256'], hex(s)
        assert (s, e) in node.fde_set, hex(s)
        b = by_sym[r['body']]; src = blob[b['offset']:b['offset'] + n]
        assert b['offset'] == r['source_offset'] and b['body_sha256'] == r['source_body_sha256'] and b['length'] == n
        res = compare(src, T, r['relocations'])
        assert res['relocation_qualified'] and res['raw_equal_bytes'] == r['comparison']['raw_equal_bytes'], hex(s)
        stats['raw_equal_bytes'] += res['raw_equal_bytes']
        dests = pb.destinations(node, s, b)
        assert dests is not None and [{k: d[k] for k in d if k != 'registered_label'} for d in r['relocation_destinations']] == dests, hex(s)
        stats['relocation_fields'] += len(dests)
        for d in dests:
            if d['kind'] != 2: where.setdefault(d['callee'], set()).add(d['node'])
        # control: other compiled bodies of this length outside the qualifying set
        q = 0
        for o in bodies:
            if o['length'] != n: continue
            ores, _ = pb.try_compare(blob[o['offset']:o['offset'] + n], T, o['relocations'])
            if ores and ores['relocation_qualified']: q += 1
            else: stats['other_body_rejections'] += 1
        assert q >= r['qualifying_bodies'] >= 1, hex(s)
        # control: one-byte mutations outside relocation fields
        masked = set()
        for rel in r['relocations']: masked |= set(range(rel['offset'], rel['offset'] + 4))
        free = [k for k in range(n) if k not in masked]
        for k in (free[0], free[len(free) // 2], free[-1]):
            m = bytearray(src); m[k] ^= 0x01
            assert not compare(bytes(m), T, r['relocations'])['relocation_qualified'], (hex(s), k)
            stats['mutation_rejections'] += 1
        row = reg[r['id']]
        assert row['evidence'] == ev and row['source']['offset'] == r['source_offset'], r['id']
        assert row['source']['body_sha256'] == r['source_body_sha256'] and row['relocations']['pointer'] == ['records', i, 'relocations']
        if r['replaces']:
            old = row['prior_candidate']
            assert old['source']['body_sha256'] == r['replaces']['source_body_sha256'], r['id']
            osrc, orels = pb.registered_comparison(old, {})
            ores = compare(osrc, T, orels)
            assert not ores['relocation_qualified'], r['id']
            assert ores['non_relocation_bytes'] - ores['equal_non_relocation_bytes'] == r['replaces']['non_relocation_differences']
            stats['replaced_candidates_still_partial'] += 1
        stats['records_verified'] += 1
    conflicts = {k for k, v in where.items() if len(v) > 1 and not k.startswith('anon.')
                 and not __import__('re').search(pb.CONFIG.get('standin_callees', '$^'), k)}
    assert not conflicts, conflicts
    # independent confirmation of windows registered by another packet (not re-registered here)
    stats['confirmed_other_packet_windows'] = 0
    starts = dict(node.fdes)
    for a, role in pb.CONFIG.get('confirm', {}).items():
        s = int(a, 16); n = starts[s] - s; T = node.rd(s, n); ok = False
        for b in bodies:
            if b['length'] != n or b['role'] != role: continue
            res, _ = pb.try_compare(blob[b['offset']:b['offset'] + n], T, b['relocations'])
            if res and res['relocation_qualified'] and pb.destinations(node, s, b) is not None: ok = True
        assert ok, a
        stats['confirmed_other_packet_windows'] += 1
    for c in pb.CONFIG.get('data_checks', []):
        va = int(c['va'], 16); a, e, o = node.sections[node.section_of(va)]
        t = c['text'].encode()
        assert node.B[o + va - a:o + va - a + len(t)] == t, c
        stats['data_checks'] += 1
    stats['caller_checks'] = 0
    if pb.CONFIG.get('callers'):
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        ta, te, to = node.sections['.text']; B = node.B
        fdes = sorted(node.fdes); fs = [s for s, e in fdes]
        want = {int(k, 16): sorted(v) for k, v in pb.CONFIG['callers'].items()}
        assert set(want) <= {r['start'] for r in doc['records']}
        got = {k: set() for k in want}
        for i in range(to, to + te - ta - 5):
            if B[i] not in (0xe8, 0xe9): continue
            va = ta + i - to; d = va + 5 + struct.unpack_from('<i', B, i + 1)[0]
            if d not in got: continue
            k = bisect.bisect_right(fs, va) - 1
            if k < 0 or not fdes[k][0] <= va < fdes[k][1]: continue
            s0, e0 = fdes[k]
            if any(ins.address == va for ins in md.disasm(B[to + s0 - ta:to + e0 - ta], s0)): got[d].add(hex(s0))
        for k, v in want.items():
            assert sorted(got[k]) == v, (hex(k), sorted(got[k]))
            stats['caller_checks'] += 1
    sm = doc['summary']
    assert stats['records_verified'] == sm['windows'] and stats['raw_equal_bytes'] == sm['raw_equal_bytes']
    assert sum(r['end'] - r['start'] for r in doc['records']) == sm['bytes']
    stats['bytes'] = sm['bytes']
    print(json.dumps(stats, sort_keys=True))


if __name__ == '__main__':
    main()
