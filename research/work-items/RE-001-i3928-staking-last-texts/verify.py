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


def main():
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes()
    node = last.data.Node()
    rel = node.relocations()
    counts = last.data.check(doc, blob, node, rel)
    for r in doc['records']:
        data = blob[r['offset']:r['offset'] + r['size']]
        build.require(build.literal(r['literal_in'], data), 'the source has the text as an ordinary literal')
        build.require(not build.literal(r['literal_in'], data[:-1]) and not build.literal(r['literal_in'], data[1:]), 'control: a shorter text is no literal of the source')
        print(f"{r['address']:#x} {r['size']} bytes equal, {data.decode()!r}, read by {r['reached_by']['function']:#x}, literal in {r['literal_in']}", flush=True)
    print('changed data records refused', last.data_controls(doc, blob, node, rel), flush=True)
    return counts


if __name__ == '__main__':
    main()
