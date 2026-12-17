#!/usr/bin/env python3
"""Windows labelled `<T as Debug>::fmt` whose function in node #115 does not load the name T.

Uses the target and the registry labels only, so it needs no build. A derived Debug of a struct prints the type's own
name. Functions that load exactly one capitalised text are checked; enums with several variants are left out. Code
written by hand, and enums with one variant, can print another word, so a row is a lead and not a verdict. The column
`loads` gives what the function loads instead. Writes debug-names.tsv.
"""
import collections
import json
from pathlib import Path
import re

import scan

HERE = Path(__file__).resolve().parent
MANGLED = re.compile(r'(?:\.\.|\$LT\$|\$RF\$)([A-Z][A-Za-z0-9]+)(?:\$LT\$.*?)?\$u20\$as\$u20\$core\.\.fmt\.\.Debug\$GT\$3fmt')
PLAIN = re.compile(r'(?:::|<)([A-Z][A-Za-z0-9]+)(?:<.*?>)? as core::fmt::Debug>::fmt')


def main():
    node, cache = scan.Node(), scan.load()
    texts, refs, funcs = collections.defaultdict(set), cache['refs'], cache['funcs']
    ro = node.by['.rodata']
    for k in range(0, len(refs), 5):
        target = refs[k + 2]
        if ro['address'] <= target < ro['address'] + ro['size']:
            match = re.match(rb'[A-Z][A-Za-z0-9]+', node.read(target, min(60, ro['address'] + ro['size'] - target)))
            if match:
                texts[funcs[refs[k]][0]].add(match[0].decode())
    windows = json.loads((scan.ROOT / 'research/catalogue/byte-coverage.json').read_text())['windows']
    rows, checked = [], 0
    for window in windows:
        label = window.get('label') or window.get('symbol') or ''
        match = MANGLED.search(label) or PLAIN.search(label)
        loaded = texts.get(window['start'] if isinstance(window['start'], int) else int(window['start'], 16))
        if not match or not loaded or len(loaded) != 1 or match[1] in ('Option', 'Result'):
            continue
        checked += 1
        # merged strings have no end mark: the loaded text may run on into the next string
        if not any(text.startswith(match[1]) for text in loaded):
            rows.append((window['start'], window['id'], match[1], ' '.join(sorted(t[:40] for t in loaded)[:6])))
    with (HERE / 'debug-names.tsv').open('w') as handle:
        handle.write('address\twindow\tname_in_label\tloads\n')
        for start, name, want, loads in sorted(rows):
            handle.write(f'{start:#x}\t{name}\t{want}\t{loads}\n')
    print({'Debug windows with one text load': checked, 'name not loaded': len(rows)})


if __name__ == '__main__':
    main()
