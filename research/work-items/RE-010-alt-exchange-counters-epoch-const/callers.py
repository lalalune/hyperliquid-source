#!/usr/bin/env python3
"""Add serde __Visitor::visit_seq bodies that census.py --write rejects only because they name no record.

A derived visit_seq over the byte SeqDeserializer references no text of its own: the record name sits in
its caller. A rejected candidate is added here when (1) census.operand_check passes, (2) its demangled
symbol is <<T as Deserialize>::deserialize::__Visitor as Visitor>::visit_seq for a plan record T, and
(3) every direct call to its #115 address comes from a first-party window (this packet's census or the
registry) whose label names the same T. The window takes that caller's component.

Order: census.py --packet P --write OBJDIR; callers.py OBJDIR; census.py --packet P --register.
"""
import hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'research/work-items/RE-008-alt-state-decoders'))
import census  # noqa: E402

census.HERE = HERE


def direct_callers(t, target):
    text = t.sec['.text']
    raw = t.raw[text[1]:text[1] + text[2]]
    out = []
    for m in re.finditer(rb'[\xe8\xe9]', raw):
        i = m.start()
        if i + 5 <= len(raw) and text[0] + i + 5 + struct.unpack_from('<i', raw, i + 1)[0] == target:
            out.append(text[0] + i)
    return out


def main(objdir):
    t = census.Target()
    plan = json.loads((HERE / 'plan.json').read_text())
    doc = json.loads((HERE / 'census.json').read_text())
    pool = bytearray((HERE / 'bodies.bin').read_bytes())
    have = {w['start'] for w in doc['windows']}
    hit = census.occupied()
    found = census.candidates(t, objdir, plan['crate'])
    types = plan['records']
    # callers: this packet's census rows and every registered node115 window
    pool_rows = [dict(w, label=w['symbol']) for w in doc['windows']] + [
        w for w in census.byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115']
    added = []
    for a in sorted(found):
        if a in have or hit(a, t.fde[a]):
            continue
        for obj, fn in found[a]:
            counts, bad, _ = census.operand_check(t, obj, fn, a)
            if bad:
                continue
            name = census.demangle([fn[0]])[0]
            rec = next((r for r in types if re.match(r'<<' + plan['crate'] + r'::([a-z_]+::)*' + r['type']
                                                     + r' as serde_core::de::Deserialize>::deserialize::__Visitor as '
                                                     r'serde_core::de::Visitor>::visit_seq::', name)), None)
            if rec is None:
                continue
            calls = direct_callers(t, a)
            owners = [w for c in calls for w in pool_rows if w['start'] <= c < w['end']]
            if not calls or len(owners) != len(calls) or any(w.get('dependency') for w in owners):
                continue
            if not all(re.search(r'::' + rec['type'] + r' as serde_core::de::Deserialize>', w['label']) for w in owners):
                continue
            comp = {w['component'] for w in owners}
            if len(comp) != 1:
                continue
            body = fn[1]
            off = pool.find(body)
            if off < 0:
                off = len(pool)
                pool += body
            target = t.read(a, len(body))
            r = census.byte_progress.compare(body, target, census.rows_for(fn))
            assert r['relocation_qualified']
            added.append({'start': a, 'end': t.fde[a], 'component': comp.pop(), 'dependency': None,
                          'symbol': name[:400], 'offset': off, 'body_sha256': hashlib.sha256(body).hexdigest(),
                          'target_body_sha256': hashlib.sha256(target).hexdigest(),
                          'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
                          'relocations': [{k: v for k, v in x.items() if k != 'symbol'} for x in census.rows_for(fn)],
                          'attribution_basis': 'sole callers ' + ' '.join(hex(c) for c in calls)
                                               + ' lie in first-party windows of ' + rec['type'] + ': ' + ' '.join(w['id'] if 'id' in w else 'census' for w in owners)})
            break
    doc['windows'] = sorted(doc['windows'] + added, key=lambda w: w['start'])
    doc['windows_total'] = len(doc['windows'])
    doc['bytes_total'] = sum(w['end'] - w['start'] for w in doc['windows'])
    doc['raw_equal_bytes'] = sum(w['raw_equal_bytes'] for w in doc['windows'])
    doc['not_selected']['operand or attribution check'] -= len(added)
    doc['not_selected']['attributed by caller (callers.py)'] = len(added)
    (HERE / 'bodies.bin').write_bytes(pool)
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':'), sort_keys=True) + chr(10))
    for w in added:
        print(hex(w['start']), w['end'] - w['start'], w['raw_equal_bytes'], w['component'], w['attribution_basis'])
    print('added', len(added), 'bytes', sum(w['end'] - w['start'] for w in added))


if __name__ == '__main__':
    main(sys.argv[1])
