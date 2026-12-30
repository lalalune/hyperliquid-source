#!/usr/bin/env python3
"""Point the registry rows of the functions in records.json at this packet's placed.bin.

Reads the shards as they are now, changes only these rows, takes the remark about an edited library, another release, an added
pass or a flag out of the label, and keeps the whole replaced row as prior_candidate."""
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()                       # the checkout whose registry is edited
REL = HERE.relative_to(HERE.parents[2]).as_posix()
SHARDS = json.loads((HERE / 'rows.json').read_text(encoding="utf-8"))      # shard -> {address: how the body was built}
sha = lambda b: hashlib.sha256(b).hexdigest()


def dump(path, value, old):
    lines = re.match(r'\{\n( +)"', old)
    text = json.dumps(value, indent=len(lines[1])) if lines else json.dumps(value, separators=(',', ':'), ensure_ascii=False)
    path.write_text(text + '\n', encoding="utf-8")


def main():
    placed = (HERE / 'placed.bin').read_bytes()
    records = {r['address']: r for r in json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['functions']}
    done = 0
    for shard, kinds in SHARDS.items():
        path = ROOT / 'research/byte-windows' / shard
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
        for address, kind in kinds.items():
            r, start = records[address], int(address, 16)
            body = placed[r['offset']:r['offset'] + r['size']]
            i, = [i for i, w in enumerate(data['windows']) if w['start'] == start and w['target'] == 'node115']
            old = data['windows'][i]
            if old['source']['path'].startswith(REL + '/'):
                old = old['prior_candidate']                   # run again after a newer build
            assert old['end'] == start + r['size'] and sha(body) == old['target_body_sha256'] == r['target_sha256'] and not r['problems']
            label = re.sub(r' \[(needs |the same code comes |other inlining |ThinLTO imports |LLVM does not infer ).*$', '', old['label'])
            label = label.replace('lz4_flex 0.14.0 (overflow-checks): ' + label.split(': ')[-1], 'lz4_flex 0.11.6 (overflow-checks): ' + r['compiled_name'])
            assert not re.search(r'needs|flags -|0\.14\.0', label), label
            read = r['basis'].get('read from #115', 0)
            data['windows'][i] = {
                **{k: old[k] for k in ('id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256') if k in old},
                'label': label,
                'source': dict(path=f'{REL}/placed.bin', encoding='binary', offset=r['offset'], length=r['size'], body_sha256=sha(body)),
                'source_kind': kind,
                'boundary_basis': f"Complete #115 .eh_frame FDE and Rust 1.95.0 ThinLTO function; {r['fields']} relocation fields placed, {read} of "
                                  f"them read from #115; equal frame instructions and LSDA call-site table ({r['call_sites']} rows)",
                'evidence': f'{REL}/records.json', 'relocations': None, 'prior_candidate': old}
            done += 1
        dump(path, data, text)
    assert done == len(records), 'a function has no row'
    path = ROOT / 'research/byte-windows.json'
    text = path.read_text(encoding="utf-8")
    index = json.loads(text)
    for name in ('placed.bin', 'records.json'):
        index['evidence_sha256'][f'{REL}/{name}'] = sha((HERE / name).read_bytes())
    for name in (f'research/byte-windows/{shard}' for shard in SHARDS):
        if name in index['evidence_sha256']:                       # some shards are pinned themselves
            index['evidence_sha256'][name] = sha((ROOT / name).read_bytes())
    dump(path, index, text)
    print(f'{done} rows point at {REL}')


if __name__ == '__main__':
    main()
