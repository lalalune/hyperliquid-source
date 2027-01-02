#!/usr/bin/env python3
"""Hourly #115 completion tracker.

Reads only generated, pinned inputs on the current tree (research/progress.json and
research/catalogue/byte-coverage.json), appends one row per component to the
evidence packet's history, and rewrites the README section between the
SWARM TRACKER markers. It makes no claim beyond those inputs.
"""
import datetime as dt
import hashlib
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '.')
PACKET = ROOT / 'research/work-items/RE-001-node115-swarm-progress-tracker'
BEGIN, END = '<!-- BEGIN SWARM TRACKER -->', '<!-- END SWARM TRACKER -->'
GENERATED = '<!-- BEGIN GENERATED PROGRESS -->'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def pct(n, d):
    return 100.0 * n / d if d else 0.0


def main():
    progress = json.loads((ROOT / 'research/progress.json').read_text())
    comp_gates = {k: v['gates'] for k, v in progress['components'].items()}
    done_names = [k for k, g in comp_gates.items() if all(g.values())]
    open_names = sorted({g for v in comp_gates.values() for g, ok in v.items() if not ok})
    done_text = (f"{len(done_names)}/{len(comp_gates)} components have every gate closed"
                 + (f" ({', '.join(done_names)})" if done_names else '') + '.'
                 + (f" Gates still open on the others: {', '.join('`' + g + '`' for g in open_names)}." if open_names else ''))
    coverage = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
    gates = {k: v['gates'] for k, v in progress['components'].items()}
    comps = coverage['components']
    target = coverage['targets']['node115']
    totals = coverage['totals']['node115']
    unwind = coverage['unwind_starts']['node115']
    head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    since = subprocess.run(['git', '-C', str(ROOT), 'rev-list', '--count', '--since=1.hour', 'HEAD'], capture_output=True, text=True).stdout.strip()
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    rows = []
    for name, g in gates.items():
        accepted = sum(1 for v in g.values() if v is True)
        c = comps.get(name, {})
        rows.append({
            'component': name,
            'gates': accepted, 'gate_total': len(g),
            'compared_bytes': c.get('bytes', 0),
            'raw_equal_bytes': c.get('raw_equal_bytes', 0),
            'windows': c.get('windows', 0),
            'raw_equal_windows': c.get('raw_equal_windows', 0),
            'relocation_qualified_windows': c.get('relocation_qualified_windows', 0),
        })
    accepted = sum(r['gates'] for r in rows)
    gate_total = sum(r['gate_total'] for r in rows)
    overall = {
        'gates': accepted, 'gate_total': gate_total,
        'text_bytes': target['text_bytes'],
        'raw_equal_bytes': totals['raw_equal_bytes'],
        'compared_bytes': totals['bytes'],
        'windows': totals['windows'], 'raw_equal_windows': totals['raw_equal_windows'],
        'indexed_starts': unwind['indexed_starts'], 'compared_indexed_starts': unwind['compared_indexed_starts'],
        'commits_last_hour': int(since or 0),
    }

    PACKET.mkdir(parents=True, exist_ok=True)
    hist = PACKET / 'history.tsv'
    if not hist.exists():
        hist.write_text('utc\thead\tcomponent\tgates\tgate_total\tcompared_bytes\traw_equal_bytes\twindows\traw_equal_windows\n')
    with hist.open('a') as f:
        stamp = now.isoformat().replace('+00:00', 'Z')
        f.write(f"{stamp}\t{head[:12]}\t_overall\t{accepted}\t{gate_total}\t{overall['compared_bytes']}\t{overall['raw_equal_bytes']}\t{overall['windows']}\t{overall['raw_equal_windows']}\n")
        for r in rows:
            f.write(f"{stamp}\t{head[:12]}\t{r['component']}\t{r['gates']}\t{r['gate_total']}\t{r['compared_bytes']}\t{r['raw_equal_bytes']}\t{r['windows']}\t{r['raw_equal_windows']}\n")
    (PACKET / 'latest.json').write_text(json.dumps({'utc': now.isoformat(), 'head': head, 'target_sha256': TARGET, 'overall': overall, 'components': rows}, indent=1, sort_keys=True) + '\n')

    # previous overall row (for the change column)
    prev = [l.split('\t') for l in hist.read_text().splitlines()[1:] if l.split('\t')[2] == '_overall']
    prev_eq = int(prev[-2][6]) if len(prev) > 1 else overall['raw_equal_bytes']

    lines = [BEGIN, '## Live completion tracker', '',
             f"Updated hourly from `research/progress.json` and `research/catalogue/byte-coverage.json` at {now:%Y-%m-%d %H:%M} UTC on [`{head[:10]}`](https://github.com/lalalune/hyperliquid-source/commit/{head}). "
             f"History: [tracker packet](research/work-items/RE-001-node115-swarm-progress-tracker/history.tsv).", '',
             f"- **Acceptance gates: {accepted}/{gate_total} ({pct(accepted, gate_total):.2f}%).** {done_text}",
             f"- **Byte identity of #115 `.text`: {overall['raw_equal_bytes']:,}/{overall['text_bytes']:,} bytes raw-equal ({pct(overall['raw_equal_bytes'], overall['text_bytes']):.3f}%)**, {overall['raw_equal_bytes'] - prev_eq:+,} bytes since the previous update. Compared bytes: {overall['compared_bytes']:,} ({pct(overall['compared_bytes'], overall['text_bytes']):.3f}%).",
             f"- Unwind starts with a comparison window: {overall['compared_indexed_starts']:,}/{overall['indexed_starts']:,} ({pct(overall['compared_indexed_starts'], overall['indexed_starts']):.2f}%). Commits on `main` in the last hour: {overall['commits_last_hour']}.",
             '', 'Byte figures include open-source dependency windows; see the generated tables below for the first-party split. A raw-equal percentage over registered windows is not a full-component denominator.', '',
             '| Component | Gates | Gate % | Compared bytes | Raw-equal bytes | Raw-equal % | Raw-equal windows |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for r in rows:
        lines.append(f"| {r['component']} | {r['gates']}/{r['gate_total']} | {pct(r['gates'], r['gate_total']):.0f}% | {r['compared_bytes']:,} | {r['raw_equal_bytes']:,} | {pct(r['raw_equal_bytes'], r['compared_bytes']):.2f}% | {r['raw_equal_windows']:,}/{r['windows']:,} |")
    lines += ['', END]
    block = '\n'.join(lines)

    readme = ROOT / 'README.md'
    text = readme.read_text()
    if BEGIN in text and END in text:
        a, b = text.index(BEGIN), text.index(END) + len(END)
        text = text[:a] + block + text[b:]
    else:
        i = text.index(GENERATED)
        text = text[:i] + block + '\n\n' + text[i:]
    readme.write_text(text)

    (PACKET / 'README.md').write_text(
        '# RE-001 · Node #115 swarm completion tracker\n\n'
        f'Target: Linux x86-64 node #115, SHA-256 `{TARGET}`.\n\n'
        'Hourly snapshot of the acceptance gates in `research/progress.json` and the byte-equality '
        'totals in `research/catalogue/byte-coverage.json`, produced by `tracker.py` in this packet. '
        '`history.tsv` keeps one row per component per update; `latest.json` is the most recent run. '
        'These are measurements of the generated registry, not new acceptance decisions.\n')
    src = pathlib.Path(__file__).resolve()
    if src != (PACKET / 'tracker.py').resolve():
        (PACKET / 'tracker.py').write_text(src.read_text())
    names = sorted(p.name for p in PACKET.iterdir() if p.is_file() and p.name not in ('MANIFEST.sha256',))
    (PACKET / 'MANIFEST.sha256').write_text(''.join(
        f"{hashlib.sha256((PACKET / n).read_bytes()).hexdigest()}  {n}\n" for n in names))
    print(f"gates {accepted}/{gate_total}; raw-equal {overall['raw_equal_bytes']:,}/{overall['text_bytes']:,}")


if __name__ == '__main__':
    main()
