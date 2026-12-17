#!/usr/bin/env python3
"""Shard research/byte-windows.json into compact <=10 MiB shard files under research/byte-windows/.

Keeps research/byte-windows.json as a compact index (<1 MiB) with:
  - all top-level metadata (`schema_version`, `reviewed_on`, `scope`, `attribution`,
    `canonical_candidates`, `targets`, `evidence_sha256`),
  - `"shards": [...]` listing repo-relative shard files (`{"schema_version":1,"windows":[...]}`),
  - `"windows": []` so legacy writers appending inline entries continue to work.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import byte_progress

MAX_SHARD_BYTES = 9 * 1024 * 1024  # 9 MiB target cap (<10% of GitHub's 100 MiB GH001 limit)
SMALL_DEP_THRESHOLD = 100 * 1024   # Group tiny dependencies into dep-other.json


def shard_registry(root=ROOT, registry_rel='research/byte-windows.json',
                   shard_dir_rel='research/byte-windows', max_shard_bytes=MAX_SHARD_BYTES):
    root = Path(root).resolve()
    registry = byte_progress.load_registry(root, registry_rel)
    windows = registry['windows']

    dep_groups = {}
    fp_groups = {}
    for w in windows:
        dep = w.get('dependency')
        if dep is not None:
            dep_groups.setdefault(dep, []).append(w)
        else:
            fp_groups.setdefault(w['component'], []).append(w)

    shard_dir = root / shard_dir_rel
    shard_dir.mkdir(parents=True, exist_ok=True)
    existing_files = {p.name for p in shard_dir.glob('*.json')}

    shard_paths = []
    written_files = set()

    def write_shard(filename, rows):
        rel = f'{shard_dir_rel}/{filename}'
        payload = json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n'
        (root / rel).write_text(payload, encoding='utf-8')
        shard_paths.append(rel)
        written_files.add(filename)
        return len(payload.encode('utf-8'))

    def write_chunked(prefix, rows):
        encoded = [json.dumps(w, separators=(',', ':')) for w in rows]
        total_est = sum(len(s) + 1 for s in encoded) + 40
        if total_est <= max_shard_bytes:
            write_shard(f'{prefix}.json', rows)
            return
        chunks = []
        cur, cur_sz = [], 40
        for w, s in zip(rows, encoded):
            need = len(s) + 1
            if cur and cur_sz + need > max_shard_bytes:
                chunks.append(cur)
                cur, cur_sz = [], 40
            cur.append(w)
            cur_sz += need
        if cur:
            chunks.append(cur)
        for idx, chunk in enumerate(chunks, 1):
            write_shard(f'{prefix}-{idx:02d}.json', chunk)

    # First-party shards grouped by component (sorted deterministically)
    for comp in sorted(fp_groups):
        write_chunked(f'fp-{comp}', fp_groups[comp])

    # Dependency shards: group tiny deps into dep-other.json, chunk large deps <= max_shard_bytes
    other_deps = []
    for dep in sorted(dep_groups):
        rows = dep_groups[dep]
        est = sum(len(json.dumps(w, separators=(',', ':'))) + 1 for w in rows)
        if est < SMALL_DEP_THRESHOLD:
            other_deps.extend(rows)
        else:
            write_chunked(f'dep-{dep}', rows)
    if other_deps:
        write_chunked('dep-other', other_deps)

    # Remove stale shard files no longer referenced
    for stale in sorted(existing_files - written_files):
        (shard_dir / stale).unlink()

    # Write compact index with empty inline windows list
    index = {k: v for k, v in registry.items() if k not in ('windows', 'shards')}
    index['shards'] = shard_paths
    index['windows'] = []
    index_payload = json.dumps(index, separators=(',', ':')) + '\n'
    (root / registry_rel).write_text(index_payload, encoding='utf-8')
    return {
        'index_bytes': len(index_payload.encode('utf-8')),
        'shard_count': len(shard_paths),
        'total_windows': len(windows),
        'shards': shard_paths,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    args = parser.parse_args()
    summary = shard_registry(args.root)
    print(json.dumps({k: v for k, v in summary.items() if k != 'shards'}, indent=2))


if __name__ == '__main__':
    main()
