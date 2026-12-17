#!/usr/bin/env python3
"""Correct the labels and owners of registered windows whose own node #115 bytes name another type.

Only `label`, `component` and `dependency` change. Bytes, extents, sources and comparison fields stay as they are, so the
code comparison of each window still holds: these bodies have the same shape for the type of the label and for the
type the node uses. Two kinds of evidence, both read from the target:

- `debug`: a derived Debug writes the type's name. The function loads it with `lea` and passes its exact length
  with `mov` (debug-names.tsv lists the candidates). The name in the row must be that text.
- `serde`: a build of the labelled type produced the text `wrong` where the node has `right` (contradictions.tsv).
  The row holds only if `right` occurs in the node and `wrong` does not occur anywhere in it.

    python3 relabel.py            # check the evidence and that the registry carries every correction
    python3 relabel.py --apply    # write the corrections into the registry shards
"""
import argparse
import csv
import re
import sys
from pathlib import Path

import capstone

import scan

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(scan.ROOT / 'tools'))
NOTE = ' [relabelled by RE-002-node115-data-objects: {}]'


def loaded_names(node, functions, start):
    """Texts that the function passes with an exact length: (lea target, text)."""
    end = functions[start]
    end = end if end > start else start + end
    rodata = node.by['.rodata']
    insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(node.read(start, end - start), start))
    out = []
    for k, insn in enumerate(insns):
        match = re.fullmatch(r'\w+, \[rip ([+-]) (0x[0-9a-f]+)\]', insn.op_str) if insn.mnemonic == 'lea' else None
        if not match:
            continue
        target = insn.address + insn.size + int(match[2], 16) * (1 if match[1] == '+' else -1)
        if not rodata['address'] <= target < rodata['address'] + rodata['size']:
            continue
        for nxt in insns[k + 1:k + 5]:
            size = re.fullmatch(r'(?:edx|ecx|esi|r8d|r9d), (0x[0-9a-f]+|\d+)', nxt.op_str) if nxt.mnemonic == 'mov' else None
            if size and 0 < int(size[1], 0) < 128:
                out.append((target, node.read(target, int(size[1], 0)).decode('utf8', 'replace')))
                break
    return out


def rows():
    with (HERE / 'relabels.tsv').open() as handle:
        yield from csv.DictReader(handle, delimiter='\t')


def check(node, row, functions, data):
    start = int(row['address'], 16)
    if row['kind'] == 'debug':
        names = [text for _, text in loaded_names(node, functions, start)]
        return row['right'] in names and row['wrong'] not in names
    return data.count(row['right'].encode()) > 0 and data.count(row['wrong'].encode()) == 0


def corrected(window, row):
    new = dict(window)
    new['label'] = row['new_label'] + NOTE.format(row['evidence'])
    new['component'] = row['component']
    if row['dependency']:
        new['dependency'] = row['dependency']
    else:
        new.pop('dependency', None)
    return new


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    import json
    from byte_windows_io import replace_windows
    node = scan.Node()
    functions, data = dict(node.functions()), node.data
    index = json.loads((scan.ROOT / 'research/byte-windows.json').read_text())
    windows = {}
    for shard in index.get('shards', []):
        for window in json.loads((scan.ROOT / shard).read_text())['windows']:
            windows[window['id']] = window
    for window in index.get('windows', []):
        windows[window['id']] = window
    failed, todo, done = [], {}, 0
    for row in rows():
        window = windows.get(row['window'])
        if window is None or window['start'] != int(row['address'], 16) or not check(node, row, functions, data):
            failed.append(row['window'])
            continue
        new = corrected(window, row)
        if new == window:
            done += 1
        else:
            todo[row['window']] = new
    if args.apply and todo and not failed:
        replace_windows(scan.ROOT, todo)
    print({'corrections': done + len(todo) + len(failed), 'evidence failed': len(failed),
           'already in the registry': done, 'written' if args.apply else 'not yet written': len(todo)})
    return 1 if failed or (todo and not args.apply) else 0


if __name__ == '__main__':
    sys.exit(main())
