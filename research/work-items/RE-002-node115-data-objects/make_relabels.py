#!/usr/bin/env python3
"""Write relabels.tsv from debug-names.tsv, contradictions.tsv and the target. relabel.py checks each row.

Debug rows: the type each name belongs to was read from the sources of the crate releases in versions.tsv and from
the Rust 1.95 library (DEBUG below). Rows whose Debug is written by hand and prints another word are kept (KEPT).
Serde rows: the text a build of the labelled type produced does not occur in the node, and the node's text does.
Option rows: `Option<T>::deserialize` passes the name of T with its length; the label names another T.
Owners come from research/work-items/RE-001-node115-function-owners when its rule is `own-type` for the node's type.
"""
import csv
import gzip
import json
import re
import subprocess
import sys

import relabel
import scan

HERE = relabel.HERE
# the registry before the corrections; later registries carry the new labels
BASE = '9ae64837e49a146fbf76e66d887a1d4bc06c751f'
STD = {'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std'}
# name loaded by the function -> (type path, dependency, note)
DEBUG = {
    'TryFromIntError': ('core::num::error::TryFromIntError', 'rust-core', ''),
    'SystemTimeError': ('std::time::SystemTimeError', 'rust-std', ''),
    'ParseFloatError': ('core::num::dec2flt::ParseFloatError', 'rust-core', ''),
    'AddrParseError': ('core::net::parser::AddrParseError', 'rust-core', ''),
    'NulError': ('alloc::ffi::c_str::NulError', 'rust-alloc', ''),
    'ErrorStack': ('openssl::error::ErrorStack', 'vendored-crates', ''),
    'ErrorCode': ('openssl::ssl::error::ErrorCode', 'vendored-crates', ''),
    'ParseError': ('chrono::format::ParseError', 'vendored-crates', ''),
    'InvalidParityValue': ('secp256k1::key::InvalidParityValue', 'vendored-crates', ''),
    'ErrorObject': ('jsonrpsee_types::error::ErrorObject', 'vendored-crates', ''),
    'Elapsed': ('tokio::time::error::Elapsed', 'vendored-crates', 'or tower::timeout::error::Elapsed, the same derived newtype of ()'),
    'NotEof': ('hyper::proto::h1::encode::NotEof', 'vendored-crates', 'hyper 0.14.29 or its fork z_forks/hyper-fork'),
    'Error': ('rocksdb::Error', 'vendored-crates', 'a struct Error { message }; rocksdb 0.21.0 has the only one among the vendored releases'),
    'Length': ('Length', 'vendored-crates', 'a derived tuple struct named Length; its crate is not determined'),
}
# labels whose Debug is written by hand or is an enum: the loaded word is right for them
KEPT = {'Box', 'CompressError', 'FromUintError', 'FromHexError', 'HeaderValue', 'Version', 'SettingsFlags', 'Ptr'}
# windows that another packet rebuilds from its own records: correcting them here would break that plan
PINNED = {'node115-w20-serde-core-1828850': 'RE-001-node115-wave20-consolidation',
          'node115-w20-serde-core-2fae740': 'RE-001-node115-wave20-consolidation'}
MARK = 'unmatched same-extent candidate'      # tests/test_node115_catalogue.py requires it on unequal windows
EXPECT = re.compile(r'^(?:struct variant |tuple variant |struct |tuple struct |newtype struct )([A-Za-z_]\w*)(?:::(\w+))?(?: with \d+ elements?)?$')
OPTION = re.compile(r'^<core::option::Option<(?:[a-z_0-9]+::)*([A-Z]\w*)(?:<[^>]*>)?> as serde_core::de::Deserialize>::deserialize')


def owner(row, kind_type, fallback):
    if row and row['rule'] == 'own-type' and row['evidence'].split(' ')[0] == kind_type:
        where, name = row['owner'].split(':', 1)
        if where == 'component':
            return name, ''
        return 'foundation', STD.get(name, 'vendored-crates')
    return fallback


def main():
    node = scan.Node()
    functions, data = dict(node.functions()), node.data
    text = subprocess.run(['git', 'show', f'{BASE}:research/catalogue/byte-coverage.json'], cwd=scan.ROOT,
                          capture_output=True, text=True, check=True).stdout
    windows = {w['start']: w for w in json.loads(text)['windows']}
    with gzip.open(scan.ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt') as handle:
        owners = {int(r['start_va'], 16): r for r in csv.DictReader(handle, delimiter='\t')}
    out, kept, pinned = [], [], []

    def add(start, kind, wrong, right, label, component, dependency, evidence):
        w = windows[start]
        if w['id'] in PINNED:
            pinned.append(w['id'])
            return
        if MARK in w['label'] and MARK not in label:
            label = f'{MARK}: {label}'
        out.append({'address': f'{start:#x}', 'window': w['id'], 'kind': kind, 'wrong': wrong, 'right': right,
                    'new_label': label, 'component': component, 'dependency': dependency, 'evidence': evidence,
                    'old_component': w.get('component', ''), 'old_dependency': w.get('dependency', ''),
                    'old_label': re.sub(r' \[relabelled by RE-002-node115-data-objects: .*\]$', '', w['label'])})

    for row in csv.DictReader((HERE / 'debug-names.tsv').open(), delimiter='\t'):
        start, wrong = int(row['address'], 16), row['name_in_label']
        if wrong in KEPT:
            kept.append(row['address'])
            continue
        names = [t for _, t in relabel.loaded_names(node, functions, start)]
        right = next(n for n in names if n in DEBUG)
        path, dependency, note = DEBUG[right]
        label = f'<{path} as core::fmt::Debug>::fmt' + (f' ({note})' if note else '')
        add(start, 'debug', wrong, right, label, 'foundation', dependency,
            f'the function passes "{right}" with its length; a derived Debug of {wrong} would pass "{wrong}"')
    seen = {int(r['address'], 16) for r in out} | {int(a, 16) for a in kept}
    for row in csv.DictReader((HERE / 'contradictions.tsv').open(), delimiter='\t'):
        start = int(row['address'], 16)
        a, b = EXPECT.match(row['compiled_data']), EXPECT.match(row['node_data'])
        if start in seen or not (a and b) or data.count(row['compiled_data'].encode()) or not data.count(row['node_data'].encode()):
            continue
        seen.add(start)
        w = windows[start]
        label = re.sub(r' \[relabelled by RE-002-node115-data-objects: .*\]$', '', w['label'])
        for old, new in ((a[1], b[1]), (a[2], b[2])):
            if old and new and old != new:
                label = re.sub(r'(?<![A-Za-z0-9_])' + re.escape(old) + r'(?![A-Za-z0-9_])', new, label)
        if label == re.sub(r' \[relabelled by .*\]$', '', w['label']):
            label += f' (node #115 instance: {b[1]}{"::" + b[2] if b[2] else ""})'
        component, dependency = owner(owners.get(start), b[1], (w.get('component', ''), w.get('dependency', '')))
        add(start, 'serde', row['compiled_data'], row['node_data'], label, component, dependency,
            f'node has "{row["node_data"]}"; "{row["compiled_data"]}" of the labelled build is absent from the node')
    for start, w in sorted(windows.items()):
        match = OPTION.match(w.get('label', ''))
        if not match or start in seen or start not in functions:
            continue
        names = [t for _, t in relabel.loaded_names(node, functions, start) if re.fullmatch(r'[A-Z]\w*', t)]
        if len(set(names)) == 1 and names[0] != match[1]:
            label = re.sub(r'(?<![A-Za-z0-9_])' + re.escape(match[1]) + r'(?![A-Za-z0-9_])', names[0], w['label'], count=1)
            add(start, 'debug', match[1], names[0], label, w.get('component', ''), w.get('dependency', ''),
                f'Option<T>::deserialize passes the name "{names[0]}" with its length; the label names {match[1]}')
    with (HERE / 'relabels.tsv').open('w') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(out[0]), delimiter='\t', lineterminator='\n')
        writer.writeheader()
        writer.writerows(out)
    print({'corrections': len(out), 'Debug labels kept': len(kept), 'left to the packet that pins them': pinned})


if __name__ == '__main__':
    sys.exit(main())
