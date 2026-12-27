"""Write PACKET/contradicted.json: keep open every field whose destination is a callee that the window's own evidence packet
compiled with a body different from the one #115 calls ('referents' entries with basis 'different body ...').

usage: contradict.py PACKET_DIR   (after engine --write; then run --write again)
Also prints how many selected windows come from packets with such referents, and how many of those reach none of the listed
addresses (for example a copy that calls other instances), so the README can state both.
"""
import json
import sys
from pathlib import Path


def referent_differences(root, path, cache):
    """{callee address: basis} for every 'referents' entry of the JSON file whose basis starts with 'different body'."""
    if path in cache:
        return cache[path]
    out = {}
    try:
        doc = json.loads((root / path).read_text())
    except (OSError, ValueError):
        cache[path] = out
        return out

    def walk(o, ref=False):
        if isinstance(o, dict):
            if ref and 'target' in o and str(o.get('basis', '')).startswith('different body'):
                t = o['target']
                t = int(t, 16) if isinstance(t, str) and t.startswith('0x') else t
                if isinstance(t, int):
                    out[t] = o['basis']
            for k, v in o.items():
                walk(v, ref or 'referent' in k)
        elif isinstance(o, list):
            for v in o:
                walk(v, ref)
    walk(doc)
    cache[path] = out
    return out


def evidence_files(row):
    """The evidence files of the row and of every row it replaced, without earlier relocation fills, plus their records.json."""
    files = set()
    while isinstance(row, dict):
        e = row.get('evidence')
        if e and '-relocations-' not in e and 'relocation-fields' not in e:
            files |= {e, '/'.join(e.split('/')[:3]) + '/records.json'}
        row = row.get('prior_candidate')
    return files


def compute(packet):
    """({window id: {field offset: reason}}, counts) for a packet after engine --write."""
    packet = Path(packet).resolve()
    root = next(p for p in packet.parents if (p / 'research/byte-windows.json').is_file())
    rows = {r['id']: r for r in json.loads((packet / 'previous.json').read_text())['windows']}
    cache, con, flagged, untouched = {}, {}, set(), set()
    for rec in json.loads((packet / 'comparison.json').read_text())['records']:
        row = rows.get(rec['id'])
        targets = {}
        for f in sorted(evidence_files(row or {})):
            targets.update(referent_differences(root, f, cache))
        if not targets:
            continue
        flagged.add(rec['id'])
        hit = False
        for field in rec['fields']:
            dest = field[4]
            if isinstance(dest, int) and dest in targets:
                con.setdefault(rec['id'], {})[str(field[0])] = (
                    f"the source packet compiled the callee at {hex(dest)} with another body ({targets[dest]})")
                hit = True
        # After a second --select/--write the kept fields are no longer placed; they are listed in `open` with this reason.
        for offset, reason in rec.get('open', []):
            if reason.startswith('contradicted: the source packet compiled the callee at '):
                dest = int(reason.split(' at ', 1)[1].split()[0], 16)
                if dest in targets:
                    con.setdefault(rec['id'], {})[str(offset)] = reason[len('contradicted: '):]
                    hit = True
        if not hit:
            untouched.add(rec['id'])
    counts = dict(windows_from_packets_with_differing_callees=len(flagged), windows_with_fields_kept_open=len(con),
                  fields_kept_open=sum(len(v) for v in con.values()), windows_reaching_none_of_the_listed_callees=len(untouched))
    return con, counts


if __name__ == '__main__':
    target = Path(sys.argv[1])
    con, counts = compute(target)
    if con:
        (target / 'contradicted.json').write_text(json.dumps(con, indent=1, sort_keys=True) + '\n')
    print(json.dumps(counts, indent=1))
