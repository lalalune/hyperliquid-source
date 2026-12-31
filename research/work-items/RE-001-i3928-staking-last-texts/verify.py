#!/usr/bin/env python3
"""Check both texts against node #115 and their harness source, without a build, and refuse changed inputs. Nothing is run. New code, MIT."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import importlib.util  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('staking_last_texts_build', HERE / 'build.py')
last = load('staking_last_verify', HERE.parent / 'RE-002-i11364-unwind-sweep-staking-last/verify.py')

EXPECTED = [(0x79d37c, 15, 'vote', 'RE-001-node115-staking-l1-vote/harness/src/tracker.rs', 0x3691520, 57220604),
            (0x7db46e, 45, 'link', 'RE-001-node115-staking-link-confirm/harness/tracker.rs', 0x469fe90, 74055776)]


def validate(doc):
    """The packet is exactly these two texts; changed metadata must be refused, not just changed bytes."""
    if set(doc) != {'target_sha256', 'data_sha256', 'records'} or len(doc['records']) != len(EXPECTED):
        raise SystemExit('records census')
    for r, (address, size, build_name, literal_in, function, instruction) in zip(doc['records'], EXPECTED):
        if set(r) != {'address', 'size', 'section', 'kind', 'input_section', 'build', 'component', 'dependency',
                      'reached_by', 'literal_in', 'offset', 'sha256', 'relocations'}:
            raise SystemExit('record keys')
        if (r['address'], r['size'], r['build'], r['literal_in']) != (address, size, build_name, literal_in):
            raise SystemExit('record census')
        if (r['section'], r['kind'], r['component'], r['dependency'], r['relocations']) != ('.rodata', 'text', 'staking', None, []):
            raise SystemExit('record metadata')
        if r['reached_by'] != {'function': function, 'instruction': instruction}:
            raise SystemExit('record reference')


def main():
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes()
    validate(doc)
    node = last.data.Node()
    rel = node.relocations()
    counts = last.data.check(doc, blob, node, rel)
    for r in doc['records']:
        data = blob[r['offset']:r['offset'] + r['size']]
        build.require(build.literal(r['literal_in'], data), 'the source has the text as an ordinary literal')
        build.require(not build.literal(r['literal_in'], data[:-1]) and not build.literal(r['literal_in'], data[1:]), 'control: a shorter text is no literal of the source')
        print(f"{r['address']:#x} {r['size']} bytes equal, {data.decode()!r}, read by {r['reached_by']['function']:#x}, literal in {r['literal_in']}")
    print('changed data records refused', last.data_controls(doc, blob, node, rel))
    return counts


if __name__ == '__main__':
    main()
