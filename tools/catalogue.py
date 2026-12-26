#!/usr/bin/env python3
"""Generate node #115 scope and evidence tables from authenticated inputs."""


def strict_int(value, base=None):
    if base is not None:
        if isinstance(base, bool) or not isinstance(base, int):
            raise TypeError("strict_int() base must be an int")
        if base != 0 and not 2 <= base <= 36:
            raise ValueError("strict_int() base must be 0 or 2..36")
    if isinstance(value, bool):
        raise TypeError("strict_int() refuses bool packet integers")
    if isinstance(value, int):
        if base is not None:
            raise TypeError("int() can't convert non-string with explicit base")
        return int(value)
    if not isinstance(value, str):
        raise TypeError(
            f"strict_int() refuses {type(value).__name__} packet integers")
    effective = 10 if base is None else base
    body = value[1:] if value.startswith("-") else value
    if not body:
        raise ValueError(f"malformed packet integer: {value!r}")
    digits, digit_base = body, effective
    prefix = body[:2].lower()
    if prefix in ("0x", "0o", "0b"):
        prefix_base = {"0x": 16, "0o": 8, "0b": 2}[prefix]
        if effective not in (0, prefix_base):
            raise ValueError(f"malformed packet integer: {value!r}")
        digits, digit_base = body[2:], prefix_base
    elif effective == 0:
        digit_base = 10
        if len(body) > 1 and body[0] == "0":
            raise ValueError(f"malformed packet integer: {value!r}")
    if not digits:
        raise ValueError(f"malformed packet integer: {value!r}")
    for char in digits:
        if "0" <= char <= "9":
            digit = ord(char) - 48
        elif "a" <= char <= "z":
            digit = ord(char) - 87
        elif "A" <= char <= "Z":
            digit = ord(char) - 55
        else:
            raise ValueError(f"malformed packet integer: {value!r}")
        if digit >= digit_base:
            raise ValueError(f"malformed packet integer: {value!r}")
    return int(value, effective)
import argparse
import bisect
import csv
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from byte_progress import fraction, load_coverage, summarize

ROOT = Path(__file__).resolve().parents[1]
ACCEPTANCE_GATES = frozenset({'mapped', 'built', 'behavior', 'identity'})
PROGRESS_START = '<!-- BEGIN GENERATED PROGRESS -->'
PROGRESS_END = '<!-- END GENERATED PROGRESS -->'
SCORECARD = 'research/work-items/RE-002-i3929-release-component-lockfile-and-gates-scorecard/scorecard.json'

def progress_totals(components, progress):
    accepted = sum(sum(progress['components'][c['id']]['gates'].values()) for c in components)
    total = len(components) * len(progress['gates'])
    return accepted, total


def byte_cells(stats):
    if not stats or not stats['windows']:
        return '0 compared | 0 registered | 0 registered'
    return ' | '.join((fraction(stats['raw_equal_bytes'], stats['bytes']),
                       fraction(stats['raw_equal_windows'], stats['windows']),
                       fraction(stats['relocation_qualified_windows'], stats['windows'])))


def render_progress_banner(inventory, coverage):
    windows = coverage['totals'].get('node115', {}).get('windows', 0) if coverage else 0
    cards = [(inventory['rust_areas'], 'RUST IMPLEMENTATION AREAS', 'Independent, bounded source work'),
             (inventory['cargo_manifests'], 'TOP-LEVEL CARGO MANIFESTS', 'Build scopes recorded in source'),
             (inventory['work_items'], 'DOCUMENTED WORK ITEMS', 'Research, evidence and limitations'),
             (windows, '#115 BYTE COMPARISON WINDOWS', 'All comparisons target node #115')]
    lines = ['<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="280" viewBox="0 0 1200 280" role="img" aria-labelledby="title desc">',
             '<title id="title">Hyperliquid Source research progress</title>',
             '<desc id="desc">Committed source and research inventory, not a completion percentage. Full node integration remains open.</desc>',
             '<rect width="1200" height="280" rx="20" fill="#071b22"/>',
             '<path d="M900 0 1060 160H1200M1030 0 1190 160M1130 0 1200 70" fill="none" stroke="#16383f" stroke-width="2"/>',
             '<g font-family="Arial, Helvetica, sans-serif">',
             '<text x="32" y="38" fill="#71f1c6" font-size="12" font-weight="700" letter-spacing="2">BINARY EVIDENCE → INDEPENDENT RUST</text>',
             '<text x="32" y="76" fill="#f0faf7" font-size="28" font-weight="700">Reconstruction in progress</text>',
             '<text x="1168" y="42" text-anchor="end" fill="#b0c9cb" font-size="12">IMPLEMENTATION TARGET · #115</text>']
    for index, (value, label, detail) in enumerate(cards):
        x = 32 + index * 288
        lines += [f'<rect x="{x}" y="103" width="272" height="121" rx="10" fill="#102c33" stroke="#21434a"/>',
                  f'<text x="{x + 18}" y="151" fill="#f0faf7" font-size="38" font-weight="700">{value:,}</text>',
                  f'<text x="{x + 18}" y="180" fill="#71f1c6" font-size="11" font-weight="700" letter-spacing=".6">{label}</text>',
                  f'<text x="{x + 18}" y="204" fill="#b0c9cb" font-size="11">{detail}</text>']
    lines += ['<text x="32" y="254" fill="#b0c9cb" font-size="12">Inventory counts describe work produced. Full-component acceptance and whole-node integration remain open.</text>',
              '</g>', '</svg>', '']
    return '\n'.join(lines)


def project_bytes(components, coverage):
    if not coverage:
        return None
    targets = {c['id']: c['artifact'] for c in components}
    return summarize([r for r in coverage['windows'] if targets[r['component']] == r['target']])


def render_component_progress(components, progress, coverage):
    lines = []
    gate_count = len(progress['gates'])
    for artifact, label in [('node115', 'Node #115 reconstruction')]:
        selected = [c for c in components if c['artifact'] == artifact]
        if not selected:
            continue
        accepted, total = progress_totals(selected, progress)
        complete = sum(all(progress['components'][c['id']]['gates'].values()) for c in selected)
        lines += [f"**{label}: {100 * accepted / total:.2f}% ({accepted}/{total} accepted gates; "
                  f"{complete}/{len(selected)} components complete).**", '']
        lines += [f"| {'Required node component' if artifact.startswith('node') else 'Tracked supervisor component'} | Accepted gates | Milestones | Compared implementation bytes | Registered implementation windows |",
                  '| --- | ---: | ---: | ---: | ---: |']
        for c in selected:
            n = sum(progress['components'][c['id']]['gates'].values())
            stats = coverage['components'].get(c['id']) if coverage else None
            lines.append(f"| [{c['name']}](COMPONENTS.md#{c['id']}) | {n}/{gate_count} | "
                         f"{100 * n / gate_count:.0f}% | {stats['bytes'] if stats else 0:,} | "
                         f"{stats['windows'] if stats else 0:,} |")
        lines += ['']
    return lines


def render_dependency_progress(coverage):
    lines = ['### Existing open-source dependency comparisons', '',
             'Reuse these dependencies under their licenses; recover private changes and validate',
             'the exact versions, build and integration. These bytes are not first-party node',
             'reconstruction. Published artifacts and bitcode alone do not prove a source build.', '',
             '| Target | Dependency | Raw matching bytes / compared | Raw-equal windows | Raw + relocation-qualified windows |',
             '| --- | --- | ---: | ---: | ---: |']
    if coverage:
        for target, dependencies in coverage['dependencies'].items():
            for dependency, stats in dependencies.items():
                lines.append(f"| {target} | {dependency} | {byte_cells(stats)} |")
        if coverage.get('extent_mismatches'):
            lines += ['', '### Unmatched candidates with different extents', '',
                      'Both complete source and target extents are authenticated. These candidates have no aligned-byte comparison and contribute no byte-equality credit or aligned-window denominator. Their full hashes, bounds and evidence remain in the byte registry and generated records.', '',
                      '| Target / candidate | Attribution | Target bytes | Source bytes | Result |',
                      '| --- | --- | ---: | ---: | --- |']
            for row in coverage['extent_mismatches']:
                lines.append(f"| {row['target']}: {row['label']} | "
                             f"{row.get('dependency', row['component'])} | "
                             f"{row['target_bytes']:,} | {row['source_bytes']:,} | "
                             'Unmatched; no aligned-byte comparison |')
    return lines + ['']



# Registry fields copied verbatim from research/byte-windows.json. The published
# coverage record keeps each window's id and computed comparison and omits these
# copies so the generated file stays below GitHub's 100 MB per-file limit; join
# on id with the registry to recover them.
REGISTRY_COPY_FIELDS = ('prior_candidate', 'source', 'boundary_basis', 'relocations', 'evidence')
# Offsets of every unequal byte, operand fields included. They took a sixth of the
# file. bytes - raw_equal_bytes gives their number, non_relocation_difference_offsets
# still lists the ones outside operand fields, and byte_progress.compare recomputes
# the full list from the pinned bodies.
RECOMPUTED_FIELDS = ('raw_difference_offsets',)
OMITTED_FIELDS = (*REGISTRY_COPY_FIELDS, *RECOMPUTED_FIELDS)


def published_coverage(coverage):
    # The encoder layout census groups raw matches by source_kind. Keep
    # that field for those consumers and omit its duplicate on other code
    # rows. The registry still holds it for every window, keyed by id.
    def code_window(row):
        fields = OMITTED_FIELDS if row['raw_equal'] else (*OMITTED_FIELDS, 'source_kind')
        return {k: v for k, v in row.items() if k not in fields}

    result = {**coverage, 'windows': [code_window(row) for row in coverage['windows']]}
    if coverage.get('data_windows'):
        # The registry uses address/size. The published comparison already
        # carries the same range as start/bytes for both code and data.
        def data_window(row):
            fields = OMITTED_FIELDS
            if 'start' in row and row.get('address') == row['start']:
                fields = (*fields, 'address')
            if 'bytes' in row and row.get('size') == row['bytes']:
                fields = (*fields, 'size')
            return {k: v for k, v in row.items() if k not in fields}

        result['data_windows'] = [data_window(row) for row in coverage['data_windows']]
    return result


# Keep every generated data-coverage shard well below GitHub's 100 MiB per-file limit
# (~28 MiB per 50,000 rows) with a compact index at research/catalogue/data-coverage.json.
DATA_COVERAGE_SHARD_ROWS = 50000
DATA_COVERAGE_INDEX = 'research/catalogue/data-coverage.json'
DATA_COVERAGE_DIR = 'research/catalogue/data-coverage'


def published_data_shards(data_rows, shard_rows=DATA_COVERAGE_SHARD_ROWS):
    shards = []
    files = {}
    for idx in range(0, len(data_rows), shard_rows):
        rel = f'{DATA_COVERAGE_DIR}/{len(shards) + 1:02d}.json'
        shards.append(rel)
        files[rel] = json.dumps({'data_windows': data_rows[idx:idx + shard_rows]}, separators=(',', ':')) + '\n'
    files[DATA_COVERAGE_INDEX] = json.dumps(
        {'schema_version': 1, 'total_windows': len(data_rows), 'shards': shards},
        indent=2,
    ) + '\n'
    return files

def update_readme_progress(readme, block):
    if readme.count(PROGRESS_START) != 1 or readme.count(PROGRESS_END) != 1:
        raise ValueError('README must contain exactly one generated progress marker pair')
    before, rest = readme.split(PROGRESS_START)
    if PROGRESS_END not in rest:
        raise ValueError('README progress markers are out of order')
    _, after = rest.split(PROGRESS_END)
    return before + PROGRESS_START + '\n' + block + '\n' + PROGRESS_END + after


def owner(path, components):
    for c in components:
        if (not isinstance(c, dict) or 'id' not in c or 'patterns' not in c
                or not isinstance(c['patterns'], list)
                or any(not isinstance(p, str) for p in c['patterns'])):
            raise ValueError('Invalid component record')
    for c in components:
        if any(fnmatch.fnmatchcase(path, p) for p in c['patterns']):
            return c['id']
    raise ValueError(f'Unclassified source path: {path}')


def validate_progress(components, progress, root):
    if not isinstance(progress, dict) or 'gates' not in progress or 'components' not in progress:
        raise ValueError('Invalid progress record')
    if not isinstance(progress['gates'], dict) or set(progress['gates']) != ACCEPTANCE_GATES:
        raise ValueError('Progress must declare exactly the four acceptance gates: mapped, built, behavior, identity')
    if not isinstance(progress['components'], dict):
        raise ValueError('Progress components must be a mapping')
    for c in components:
        if (not isinstance(c, dict)
                or not {'id', 'name', 'scope', 'artifact', 'first_task', 'depends_on'} <= c.keys()
                or not isinstance(c['scope'], str) or not isinstance(c['depends_on'], list)
                or any(not isinstance(c[key], str) or not c[key]
                       for key in ('id', 'name', 'artifact', 'first_task'))):
            raise ValueError('Invalid component record')
    ids = [c['id'] for c in components]
    if len(set(ids)) != len(ids):
        raise ValueError('Duplicate component id')
    ids = set(ids)
    if set(progress['components']) != ids:
        raise ValueError('Progress components differ from scope')
    for c in components:
        deps = c['depends_on']
        if any(not isinstance(dep, str) for dep in deps) or not set(deps) <= ids:
            raise ValueError('Unknown dependency')
        if len(set(deps)) != len(deps) or c['id'] in deps:
            raise ValueError('Duplicate or self dependency')
        row = progress['components'][c['id']]
        if (not isinstance(row, dict) or not {'gates', 'raw_equal_bodies', 'normalized_only_bodies',
                'total_function_windows', 'evidence'} <= row.keys()):
            raise ValueError('Invalid progress record')
        if (not isinstance(row['gates'], dict) or set(row['gates']) != set(progress['gates'])
                or any(type(v) is not bool for v in row['gates'].values())):
            raise ValueError('Invalid acceptance gate record')
        accepted = [row['gates'][gate] for gate in ('mapped', 'built', 'behavior', 'identity')]
        if accepted != sorted(accepted, reverse=True):
            raise ValueError('Acceptance gates out of order')
        if any(type(row[k]) is not int for k in ('raw_equal_bodies', 'normalized_only_bodies')):
            raise ValueError('Invalid match count')
        if row['raw_equal_bodies'] < 0 or row['normalized_only_bodies'] < 0:
            raise ValueError('Negative match count')
        total = row['total_function_windows']
        if total is not None and (type(total) is not int or total < 0 or row['raw_equal_bodies'] + row['normalized_only_bodies'] > total):
            raise ValueError('Invalid match denominator')
        if not isinstance(row['evidence'], list):
            raise ValueError('Invalid progress record')
        if any(row['gates'].values()) and not row['evidence']:
            raise ValueError('Completed gates require reviewed evidence records')
        for evidence in row['evidence']:
            if not isinstance(evidence, str):
                raise ValueError('Invalid progress evidence record')
            p = (root / evidence).resolve()
            if not p.is_relative_to(root.resolve()) or not p.is_file():
                raise ValueError('Missing or external progress evidence')
    graph = {c['id']: c['depends_on'] for c in components}
    visiting = set()
    visited = set()
    # Explicit stack, not recursion: a dependency chain a few
    # hundred components deep used to raise RecursionError
    # instead of the cycle verdict (or a clean pass). Each frame
    # holds the node and its remaining dependency iterator, so
    # visiting/visited transitions match the recursive walk.
    for start in graph:
        if start in visited:
            continue
        visiting.add(start)
        stack = [(start, iter(graph[start]))]
        while stack:
            node, deps = stack[-1]
            descended = False
            for dep in deps:
                if dep in visiting:
                    raise ValueError('Dependency cycle')
                if dep not in visited:
                    visiting.add(dep)
                    stack.append((dep, iter(graph[dep])))
                    descended = True
                    break
            if not descended:
                visiting.remove(node)
                visited.add(node)
                stack.pop()


def authenticated_binary(root, relative):
    """Authenticate the immutable byte snapshot used by catalogue analysis."""
    from artifacts import manifest_item
    item = manifest_item(root, relative)
    data = (root / relative).read_bytes()
    if len(data) != item['size'] or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise ValueError(f'Artifact size/SHA-256 mismatch: {root / relative}')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    generated = generate()
    for relative, content in generated.items():
        path = ROOT / relative
        if args.check:
            if not path.is_file() or path.read_bytes() != content.encode():
                raise SystemExit(f'Stale catalogue: {relative}; run make catalogue')
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8', newline='\n')
    shard_dir = ROOT / DATA_COVERAGE_DIR
    if shard_dir.is_dir():
        for existing in sorted(shard_dir.glob('*.json')):
            rel = existing.relative_to(ROOT).as_posix()
            if rel not in generated:
                if args.check:
                    raise SystemExit(f'Stale catalogue shard: {rel}; run make catalogue')
                existing.unlink()
    print('Catalogue and progress tables match pinned inputs.' if args.check else 'Catalogue and progress tables regenerated.')


def implementation_inventory(root):
    if (root / '.git').exists():
        raw = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z', '--', 'src', 'research/work-items'], env=dict(os.environ, GIT_OPTIONAL_LOCKS='0'))
        paths = [os.fsdecode(n).split('/') for n in raw.split(b'\0') if n and (root / os.fsdecode(n)).is_file()]
    else:
        paths = [p.relative_to(root).parts for area in ('src', 'research/work-items') for p in (root / area).rglob('*') if p.is_file()]
    rust_paths = {f'src/{p[1]}' for p in paths if p[0] == 'src' and len(p) >= 3 and p[-1].endswith('.rs')}
    return {'rust_areas': len(rust_paths), 'rust_paths': rust_paths,
            'cargo_manifests': sum(p[0] == 'src' and len(p) == 3 and p[-1] == 'Cargo.toml' for p in paths),
            'work_items': sum(tuple(p[:2]) == ('research', 'work-items') and len(p) == 4 and p[-1] == 'README.md' for p in paths),
            'work_item_manifests': len({p[2] for p in paths if tuple(p[:2]) == ('research', 'work-items') and len(p) == 4 and p[-1] in ('MANIFEST.sha256', 'manifest.sha256')})}


def unwind_start_coverage(index, windows, target):
    """Count indexed addresses that are also starts of aligned comparison windows."""
    indexed = {entry['start'] for entry in index}
    compared = {row['start'] for row in windows if row['target'] == target}
    unindexed = [row for row in windows if row['target'] == target and row['start'] not in indexed]
    return {'indexed_starts': len(indexed), 'compared_indexed_starts': len(compared & indexed),
            'unindexed_window_ids': [row['id'] for row in unindexed],
            'unindexed_window_bytes': sum(row['bytes'] for row in unindexed)}


def render_completion_details(components, progress, coverage=None, inventory=None, questions=None):
    accepted, total = progress_totals(components, progress)
    lines = []
    if inventory:
        lines += [f"**{inventory['rust_areas']} active Rust implementation areas · {inventory['cargo_manifests']} top-level Cargo manifests · {inventory['work_items']} #115 research work items.**", '',
                  'These inventory counts describe available work, not completed components.', '']
    complete = sum(all(progress['components'][c['id']]['gates'].values()) for c in components)
    registered = sum(bool(c.get('implementation_paths')) for c in components)
    paths = sum(len(c.get('implementation_paths', [])) for c in components)
    lines += ['## Completion percentages', '',
              '| Measure | Completed / scope | Percentage |',
              '| --- | ---: | ---: |',
              f'| Accepted full-scope gates | {accepted}/{total} | {100 * accepted / total:.2f}% |',
              f'| Complete node components | {complete}/{len(components)} | {100 * complete / len(components):.2f}% |']
    for gate, label in [('mapped', 'Components fully mapped'), ('built', 'Components fully built'),
                        ('behavior', 'Components with full behavioral validation'),
                        ('identity', 'Components with full code/data identity')]:
        count = sum(progress['components'][c['id']]['gates'][gate] for c in components)
        lines.append(f'| {label} | {count}/{len(components)} | {100 * count / len(components):.2f}% |')
    if coverage:
        stats = coverage['totals']['node115']
        target = coverage['targets']['node115']
        size = target['text_bytes']
        file_size = target['file_bytes']
        reloc_bytes = sum(w['bytes'] for w in coverage['windows']
                          if w['target'] == 'node115' and w['relocation_qualified'])
        data_stats = coverage.get('data_totals', {}).get('node115', {})
        data_bytes = data_stats.get('bytes', 0)
        data_raw_equal = data_stats.get('raw_equal_bytes', 0)
        whole_bytes = stats['bytes'] + data_bytes
        whole_raw_equal = stats['raw_equal_bytes'] + data_raw_equal
        first_party_bytes = sum(row['bytes'] for row in coverage['components'].values())
        lines += [f"| Target .text bytes compared | {stats['bytes']:,}/{size:,} | {100 * stats['bytes'] / size:.5f}% |",
                  f"| Target .text bytes raw-equal | {stats['raw_equal_bytes']:,}/{size:,} | {100 * stats['raw_equal_bytes'] / size:.5f}% |",
                  f"| Target .text bytes relocation-qualified | {reloc_bytes:,}/{size:,} | {100 * reloc_bytes / size:.5f}% |",
                  f"| Non-.text file-backed bytes compared | {data_bytes:,}/{file_size - size:,} | {100 * data_bytes / (file_size - size):.5f}% |",
                  f"| Non-.text file-backed bytes raw-equal | {data_raw_equal:,}/{file_size - size:,} | {100 * data_raw_equal / (file_size - size):.5f}% |",
                  f"| Whole-ELF bytes compared | {whole_bytes:,}/{file_size:,} | {100 * whole_bytes / file_size:.5f}% |",
                  f"| Whole-ELF bytes raw-equal | {whole_raw_equal:,}/{file_size:,} | {100 * whole_raw_equal / file_size:.5f}% |",
                  f"| First-party .text bytes compared | {first_party_bytes:,}/{size:,} | {100 * first_party_bytes / size:.5f}% |"]
        unwind = coverage.get('unwind_starts', {}).get('node115')
        if unwind and unwind['indexed_starts']:
            matched, indexed = unwind['compared_indexed_starts'], unwind['indexed_starts']
            lines.append(f"| Indexed unwind starts with a comparison window at the same address | {matched:,}/{indexed:,} | {100 * matched / indexed:.5f}% |")
    lines.append(f'| Component work areas with registered Rust paths | {registered}/{len(components)} | {100 * registered / len(components):.2f}% |')
    if inventory:
        if inventory.get('rust_areas'):
            # A manifest can point at another area's lib.rs without owning Rust sources.
            registered_paths = {p for c in components for p in c.get('implementation_paths', [])}
            covered = len(registered_paths & inventory['rust_paths'])
            lines.append(f"| Active `src/` Rust areas registered in `components.json` | {covered}/{inventory['rust_areas']} | {100 * covered / inventory['rust_areas']:.2f}% |")
        if inventory.get('work_items') and 'work_item_manifests' in inventory:
            lines.append(f"| Research work items with top-level `MANIFEST.sha256`/`manifest.sha256` | {inventory['work_item_manifests']:,}/{inventory['work_items']:,} | {100 * inventory['work_item_manifests'] / inventory['work_items']:.2f}% |")
    if questions:
        reviewed_q = sum(q.get('evidence_status') == 'reviewed' for q in questions)
        lines.append(f'| Tracked research questions with reviewed evidence | {reviewed_q}/{len(questions)} | {100 * reviewed_q / len(questions):.2f}% |')
    lines += ['', 'Gate percentages require acceptance of the full component scope.',
              'Byte percentages cover the authenticated comparison registry, including dependencies;',
              'they do not measure whole-node completion or remaining engineering effort.',
              'Unwind starts (`make index`) are not a complete function census, and inventory/registration percentages do not claim component completion.', '']
    lines += [f'Registered bounded Rust work occurs in **{registered}/{len(components)} component work areas**',
              f'(**{paths} implementation paths**, {100 * registered / len(components):.2f}% of work areas). These are fragment registrations, not completed components.',
              'Each fragment keeps its own #115 contract; an integrated node executable remains unaccepted.', '']
    return lines


# Inventory rows with these classes name functions that belong to another module.
NOT_OWNED = ('registered_elsewhere', 'caller')
INVENTORY_PACKET = re.compile(r'RE-\d+-node115-(.+)-(?:mapped|owned)-inventory')


def _replaced_packets(root, path):
    """Return the packet names one packet's records.json hides, validated.

    The inventory packets are the denominator of the published per-module
    progress: a row the reader silently drops, double-counts or misreads
    moves the README percentages without any gate noticing. So the packet
    contract every committed packet already satisfies is enforced whole:
    records.json is a duplicate-free object whose replaces_scope_of names
    discovered packets, and inventory.tsv has one start, end and size
    column, uniform rows, 0x addresses, a positive size equal to
    end - start, and no duplicated start. Counted extents must also not overlap
    each other or a registered window, or their bytes count twice.
    """
    name = path.parent.name
    def invalid(reason):
        return ValueError(f'Invalid inventory packet {name}: {reason}')
    for candidate in (path, path.parent / 'records.json'):
        if candidate.exists() and not candidate.resolve().is_relative_to(root):
            raise invalid(f'{candidate.name} resolves outside the repository')
    replaced = []
    records = path.parent / 'records.json'
    if records.is_file():
        try:
            data = _loads_json(records.read_text(encoding='utf-8'))
        except (ValueError, UnicodeDecodeError) as error:
            raise invalid(f'records.json is not valid duplicate-free JSON ({error})')
        if not isinstance(data, dict):
            raise invalid('records.json must be a JSON object')
        replaced = data.get('replaces_scope_of', [])
        if (not isinstance(replaced, list)
                or any(not isinstance(item, str) or not item for item in replaced)
                or len(set(replaced)) != len(replaced)):
            raise invalid('replaces_scope_of must list packet names once each')
        if name in replaced:
            raise invalid('a packet cannot replace its own scope')
    return replaced


def _inventory_entries(root, path):
    """Return [(start, size, owner class)] for one counted packet, validated."""
    name = path.parent.name
    def invalid(reason):
        return ValueError(f'Invalid inventory packet {name}: {reason}')
    if not path.resolve().is_relative_to(root):
        raise invalid('inventory.tsv resolves outside the repository')
    try:
        with path.open(encoding='utf-8-sig', newline='') as stream:
            rows = [row for row in csv.reader(stream, delimiter='\t',
                                              quoting=csv.QUOTE_NONE) if row]
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise invalid(f'inventory.tsv is unreadable ({error})')
    if not rows:
        raise invalid('inventory.tsv is empty')
    header, body = rows[0], rows[1:]
    if any(not column for column in header) or len(set(header)) != len(header):
        raise invalid('inventory.tsv header repeats or blanks a column')
    def column(*names):
        present = [column for column in names if column in header]
        if len(present) > 1:
            raise invalid(f'inventory.tsv carries both {" and ".join(present)}')
        return header.index(present[0]) if present else None
    start_at = column('start_va', 'start')
    end_at = column('end_va', 'end')
    size_at = column('size')
    class_at = column('ownership_status', 'ownership_class', 'class', 'scope')
    if start_at is None or end_at is None or size_at is None:
        raise invalid('inventory.tsv needs start, end and size columns')
    if not body:
        raise invalid('inventory.tsv lists no functions')
    entries, seen = [], set()
    for number, row in enumerate(body, start=2):
        if len(row) != len(header):
            raise invalid(f'inventory.tsv line {number} has {len(row)} fields, '
                          f'header has {len(header)}')
        start_text, end_text, size_text = row[start_at], row[end_at], row[size_at]
        if not re.fullmatch(r'0x[0-9a-fA-F]+', start_text) \
                or not re.fullmatch(r'0x[0-9a-fA-F]+', end_text) \
                or not re.fullmatch(r'[0-9]+', size_text):
            raise invalid(f'inventory.tsv line {number} needs 0x start/end '
                          'and a decimal size')
        start, end, size = strict_int(start_text, 16), strict_int(end_text, 16), strict_int(size_text)
        if size <= 0 or end - start != size:
            raise invalid(f'inventory.tsv line {number} size {size} does not '
                          f'match its extent {start_text}..{end_text}')
        if start in seen:
            raise invalid(f'inventory.tsv repeats start {start_text}')
        seen.add(start)
        entries.append((start, size, row[class_at] if class_at is not None else ''))
    return entries


def check_inventory_components(root, components):
    """Refuse a mapped/owned inventory packet that names no registered module.

    module_code skips such a packet because its callers may ask about only some
    modules. The published percentages use every module, so there a misspelled or
    renamed component would silently drop the packet from its denominator.
    """
    known = {c['id'] for c in components}
    for path in sorted((Path(root) / 'research/work-items').glob('*-inventory/inventory.tsv')):
        packet = INVENTORY_PACKET.fullmatch(path.parent.name)
        if packet and packet[1] not in known:
            raise ValueError(f'Invalid inventory packet {path.parent.name}: '
                             f'unknown component {packet[1]}')


def module_code(root, components, coverage):
    """Map each module to {function start: (bytes, matched)} for its known first-party code.

    The scope is every registered first-party window plus every function in the
    module's inventory packet that is not registered to a library or another module.
    An inventory whose records.json names packets in replaces_scope_of hides those packets.
    """
    root = Path(root).resolve()
    code = {c['id']: {} for c in components}
    registered = set()
    registered_extents = []
    for w in coverage['windows']:
        if w['target'] == 'node115':
            registered.add(w['start'])
            registered_extents.append((w['start'], w['start'] + w['bytes']))
            if 'dependency' not in w:
                code[w['component']][w['start']] = (w['bytes'], w['relocation_qualified'])
    registered_extents.sort()
    registered_ends = []
    for _, end in registered_extents:
        registered_ends.append(max(end, registered_ends[-1] if registered_ends else end))
    paths = sorted((root / 'research/work-items').glob('*-inventory/inventory.tsv'))
    discovered = {path.parent.name for path in paths}
    replaced = set()
    for path in paths:
        for hidden in _replaced_packets(root, path):
            if hidden not in discovered:
                raise ValueError(f'Invalid inventory packet {path.parent.name}: '
                                 f'replaces_scope_of names undiscovered packet {hidden}')
            replaced.add(hidden)
    inventoried = {c['id']: {} for c in components}
    inventoried_extents = {c['id']: [] for c in components}
    for path in paths:
        packet = INVENTORY_PACKET.fullmatch(path.parent.name)
        if not packet or packet[1] not in code or path.parent.name in replaced:
            continue
        for start, size, owner_class in _inventory_entries(root, path):
            if start in registered or owner_class.startswith(NOT_OWNED):
                continue
            previous = inventoried[packet[1]].get(start)
            if previous is not None:
                if previous != size:
                    raise ValueError(f'Invalid inventory packet {path.parent.name}: '
                                     f'start {start:#x} already inventoried for '
                                     f'{packet[1]} with size {previous}, not {size}')
                continue
            end = start + size
            at = bisect.bisect_right(registered_extents, (start, end))
            crosses = bool(at) and registered_ends[at - 1] > start
            left, cursor = size, start
            while not crosses and at < len(registered_extents) and registered_extents[at][0] < end:
                # A window of only part of this function (say, a matched suffix)
                # already counts its own bytes; keep the rest of the function here.
                window_start, window_end = registered_extents[at]
                crosses = window_end > end
                left -= max(0, window_end - max(cursor, window_start))
                cursor = max(cursor, window_end)
                at += 1
            if crosses:
                raise ValueError(f'Invalid inventory packet {path.parent.name}: '
                                 f'extent {start:#x}..{end:#x} overlaps a registered window')
            extents = inventoried_extents[packet[1]]
            at = bisect.bisect_right(extents, (start, end))
            if (at and extents[at - 1][1] > start) or \
                    (at < len(extents) and extents[at][0] < end):
                raise ValueError(f'Invalid inventory packet {path.parent.name}: '
                                 f'extent {start:#x}..{end:#x} overlaps another '
                                 f'inventoried extent for {packet[1]}')
            extents.insert(at, (start, end))
            inventoried[packet[1]][start] = size
            if left:
                code[packet[1]][start] = (left, False)
    return code


def supported_milestones(progress, requirements):
    """Count milestones whose evidence covers the full scope.

    A map, behavior or identity gate needs a declared function total: without one
    there is no full scope to cover. RR-01 is the component gates themselves and
    RR-11 is optional, so nine delivery requirements remain, plus whole-ELF identity.
    RR-09 and RR-10 need state synced from the chosen network, so offline approval
    counts only after RR-08, network compatibility, is approved.
    """
    gates = sum(row['gates'][gate] for row in progress['components'].values() for gate in row['gates']
                if gate == 'built' or row['total_function_windows'] is not None)
    delivery = [r for r in requirements if r['id'] not in ('RR-01', 'RR-11')]
    networked = any(r['id'] == 'RR-08' and r['status'] == 'approved' for r in delivery)
    approved = sum(r['status'] == 'approved' and (networked or r['id'] not in ('RR-09', 'RR-10'))
                   for r in delivery)
    total = len(progress['components']) * len(progress['gates']) + len(delivery) + 1
    return gates + approved, total, approved, len(delivery)


def render_readme_progress(components, progress, coverage, code, requirements):
    def share(stats):
        done, size = sum(n for n, matched in stats if matched), sum(n for n, _ in stats)
        return done, size, 100 * done / size if size else 0
    merged = {start: value for c in components for start, value in code[c['id']].items()}
    done, size, percent = share(merged.values())
    milestones, milestone_total, approved, delivery = supported_milestones(progress, requirements)
    low = 100 * milestones / milestone_total
    text = coverage['targets']['node115']['text_bytes']
    windows = [w for w in coverage['windows'] if w['target'] == 'node115']
    matched = sum(w['bytes'] for w in windows if w['relocation_qualified'])
    libraries = sum(w['bytes'] for w in windows if 'dependency' in w)
    gates = [progress['components'][c['id']]['gates'] for c in components]
    built, complete = sum(g['built'] for g in gates), sum(all(g.values()) for g in gates)
    lines = ['<!-- Generated by make catalogue. Edit tools/catalogue.py, not this block. -->', '',
             f'## Estimated total completion: {low:.0f}–{percent:.0f}%', '',
             '| Measure | Done | Share |', '| --- | ---: | ---: |',
             f'| Milestones with complete evidence | {milestones} of {milestone_total} | **{low:.0f}%** |',
             f'| Node code matched | {done / 1e6:.1f} of {size / 1e6:.1f} MB | **{percent:.0f}%** |',
             f'| All code matched, including libraries | {matched / 1e6:.1f} of {text / 1e6:.1f} MB | {100 * matched / text:.0f}% |',
             f'| Modules that build | {built} of {len(components)} | {100 * built / len(components):.0f}% |',
             f'| Modules finished | {complete} of {len(components)} | {100 * complete / len(components):.0f}% |',
             f'| Delivery requirements met | {approved} of {delivery} | {100 * approved / delivery:.0f}% |', '',
             'The low end counts only milestones with evidence for their full scope. The high end is the share of',
             'known node code with a matching rebuild. Code counts as matched when it equals the original after',
             f'masking linked addresses. Another {(text - libraries - size) / 1e6:.1f} MB is not yet assigned to a module or a matched library.', '',
             '## Progress by module', '',
             '| Module | Code matched | Functions matched | Known code |', '| --- | ---: | ---: | ---: |']
    rows = []
    for c in components:
        functions = code[c['id']].values()
        _, module_size, module_percent = share(functions)
        rows.append((module_percent, f"| [{c['name']}](docs/COMPONENTS.md#{c['id']}) | **{module_percent:.0f}%** | "
                     f'{sum(m for _, m in functions):,} of {len(functions):,} | {module_size / 1000:,.0f} KB |'))
    lines += [row for _, row in sorted(rows, key=lambda r: -r[0])]
    lines += ['', 'These percentages measure matching code, not tested behavior. Totals can change as functions are assigned.',
              'See the [detailed progress tables](docs/PROGRESS.md) for gates, libraries and byte counts.']
    return '\n'.join(lines)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate key in catalogue input: {key}')
        result[key] = value
    return result


def _reject_constant(name):
    raise ValueError(f'Non-finite number in catalogue input: {name}')


def _finite_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError(f'Non-finite number in catalogue input: {text}')
    return value


def _loads_json(raw):
    # Strict catalogue JSON, as in byte_progress.loads_evidence: duplicate
    # keys, NaN/Infinity constants and overflowing literals such as 1e999
    # (which float() decodes to inf) are refused. Component rows are copied
    # verbatim into the generated research/catalogue/components.json, so a
    # non-finite value accepted here was re-emitted as the invalid JSON
    # tokens NaN/Infinity in the published catalogue.
    return json.loads(raw, object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant,
                      parse_float=_finite_float)


def _load_json(path):
    return _loads_json(Path(path).read_text(encoding='utf-8'))


def generate(root=ROOT):
    config = _load_json(root / 'research/components.json')
    components = config['components']
    progress = _load_json(root / 'research/progress.json')
    validate_progress(components, progress, root)
    if progress.get('baseline') != 'node115' or any(c['artifact'] != 'node115' for c in components):
        raise ValueError('Only node115 belongs in the active reconstruction scope')
    check_inventory_components(root, components)
    data = authenticated_binary(root, 'artifacts/node/115/hl-node')
    from elf_index import unwind_index
    _, index = unwind_index(data)
    inv = _load_json(root / 'research/imported/hl-node-115.inventory.json')
    if len(index) != inv['fde_count_eh_frame_hdr']:
        raise ValueError('Inventory unwind count differs from the authenticated node115 binary')
    paths = sorted(f'{crate}/{file}' for crate, files in inv['first_party_files'].items()
                   if crate in config['known_first_party_crates'] for file in files)
    rows = []
    for c in components:
        observed = [p for p in paths if owner(p, components) == c['id']]
        rows.append({**c, 'embedded_paths_115': observed})
    coverage = load_coverage(root, 'research/byte-windows.json', components)
    unwind = unwind_start_coverage(index, coverage['windows'], 'node115')
    coverage['unwind_starts'] = {'node115': unwind}
    inventory = implementation_inventory(root)
    output = {'schema_version': 2, 'baseline': 'node115',
              'limitations': 'Work allocation and observed paths are not a complete function map or recovered Cargo graph.',
              'path_totals': {'node115': len(paths)}, 'components': rows}
    from question_registry import render_question_catalogue
    questions_json, questions_md = render_question_catalogue(root)
    questions = json.loads(questions_json, object_pairs_hook=_unique_object).get('questions', [])
    accepted, total = progress_totals(components, progress)
    # One file with both kinds of window passed GitHub's 100 MiB per-file limit, so data rows have their own.
    published = published_coverage(coverage)
    data_rows = published.pop('data_windows', [])
    result = {'research/catalogue/components.json': json.dumps(output, indent=2)+'\n',
              'research/catalogue/byte-coverage.json': json.dumps(published, separators=(',', ':'))+'\n',
              **published_data_shards(data_rows),
              'research/catalogue/seed-candidates.json': json.dumps({'binary_sha256': hashlib.sha256(data).hexdigest(), 'status': 'No inferred reference-address seeds. Use node115 work-item records and its authenticated FDE index.', 'items': []}, indent=2)+'\n',
              'README.md': update_readme_progress((root/'README.md').read_text(), render_readme_progress(components, progress, coverage, module_code(root, components, coverage), _load_json(root / SCORECARD)['release_requirements'])),
              'docs/assets/research-progress.svg': render_progress_banner(inventory, coverage),
              'research/catalogue/questions.json': questions_json,
              'docs/QUESTIONS.md': questions_md}
    stats = coverage['totals']['node115']; target = coverage['targets']['node115']
    data_stats = coverage.get('data_totals', {}).get('node115', {})
    data_bytes = data_stats.get('bytes', 0)
    data_raw_equal = data_stats.get('raw_equal_bytes', 0)
    non_text_bytes = target['file_bytes'] - target['text_bytes']
    detailed = ['# Node #115 reconstruction progress', '', 'Generated by `make catalogue`; component gates and byte comparisons are distinct measures.', '',
                f"Full-scope acceptance reviewed on **{progress['reviewed_on']}**.", '',
                *render_component_progress(components, progress, coverage), f'Accepted full-scope gates: **{accepted}/{total}**.', '',
                *render_completion_details(components, progress, coverage, inventory, questions),
                *render_dependency_progress(coverage), '## Full target coverage', '',
                f"Compared .text: {stats['bytes']:,}/{target['text_bytes']:,} bytes ({100 * stats['bytes'] / target['text_bytes']:.5f}%). Raw-equal positions: {stats['raw_equal_bytes']:,}/{target['text_bytes']:,} ({100 * stats['raw_equal_bytes'] / target['text_bytes']:.5f}%). Whole ELF reproduced: no.", '',
                f"Compared non-.text file-backed data: {data_bytes:,}/{non_text_bytes:,} bytes ({100 * data_bytes / non_text_bytes:.5f}%). Raw-equal positions: {data_raw_equal:,}/{non_text_bytes:,} ({100 * data_raw_equal / non_text_bytes:.5f}%).", '',
                f"Of {unwind['indexed_starts']:,} node #115 unwind-index entries, {unwind['compared_indexed_starts']:,} start at the address of a compared code window. This counts starting addresses regardless of the window's end. "
                f"The [byte coverage record](../research/catalogue/byte-coverage.json) lists the {len(unwind['unindexed_window_ids']):,} compared code windows that start elsewhere; their {unwind['unindexed_window_bytes']:,} bytes are included in the .text comparison above. See the [node #115 unwind-gap provider comparison](../research/work-items/RE-001-fde-gap-classes/README.md#source-providers-for-the-gap-islands).", '',
                '| Whole ELF bytes | .text bytes | Other executable bytes | Allocated data/metadata bytes | Zero-fill bytes |',
                '| ---: | ---: | ---: | ---: | ---: |',
                '| '+' | '.join(f"{target[k]:,}" for k in ['file_bytes','text_bytes','other_executable_bytes','allocated_data_bytes','zero_fill_bytes'])+' |', '',
                '## Registered code windows', '', '| Window | ELF VA interval | Source | Raw matching bytes |', '| --- | --- | --- | ---: |']
    for row in coverage['windows']:
        detailed.append(f"| [{row['label']}](../{row['evidence']}) | `{row['start']:#x}..{row['end']:#x}` | {row['source_kind']} | {fraction(row['raw_equal_bytes'],row['bytes'])} |")
    if coverage.get('data_windows'):
        by_section = {}
        for row in coverage['data_windows']:
            sec = by_section.setdefault(row['section'], {'windows': 0, 'bytes': 0, 'raw_equal_bytes': 0, 'relocation_bytes': 0})
            sec['windows'] += 1
            sec['bytes'] += row['bytes']
            sec['raw_equal_bytes'] += row['raw_equal_bytes']
            sec['relocation_bytes'] += row['relocation_bytes']
        detailed += ['', '## Registered data windows', '',
                     f"Per-window records ({len(coverage['data_windows']):,} windows) are indexed in [data-coverage.json](../{DATA_COVERAGE_INDEX}) and sharded under `{DATA_COVERAGE_DIR}/` so every generated file stays below GitHub's 100 MiB limit.", '',
                     '| Section | Windows | Raw matching bytes | Relocated bytes |',
                     '| --- | ---: | ---: | ---: |']
        for sec, st in sorted(by_section.items(), key=lambda kv: (-kv[1]['bytes'], kv[0])):
            detailed.append(f"| `{sec}` | {st['windows']:,} | {fraction(st['raw_equal_bytes'], st['bytes'])} | {st['relocation_bytes']:,} |")
    detailed += ['', 'The code window list is not a function census. Data, calls, ABI, relocations and whole-program behavior remain acceptance requirements. Data windows cover only their declared file-backed objects, not final placement or the pointed-to objects unless separately registered.', '']
    result['docs/PROGRESS.md'] = '\n'.join(detailed)
    mapped = ['# Node #115 component map', '', 'Generated by `make catalogue`. These are work allocations, not recovered crate boundaries or complete function ownership.', '',
              f"The authenticated inventory contains {len(paths)} allowlisted source-path observations. Diagnostic strings do not establish complete source coverage.", '']
    for row in rows:
        mapped += [f"<a id=\"{row['id']}\"></a>", f"## {row['name']}", '', row['scope']+'.', '',
                   '- Target: node115.', '- Implementation paths: '+(', '.join('`'+p+'`' for p in row.get('implementation_paths',[])) or 'not yet implemented')+'.',
                   f"- Observed diagnostic paths: {len(row['embedded_paths_115'])}.", '- First task: '+row['first_task'], '']
    result['docs/COMPONENTS.md'] = '\n'.join(mapped)
    return result

if __name__ == '__main__':
    main()
