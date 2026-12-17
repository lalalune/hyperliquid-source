"""Regenerate the archived #115 block cases using only the static model."""
import hashlib
import json
from pathlib import Path
import runpy
import sys


def generate(packet, path):
    oracle = runpy.run_path(str(packet / 'compare_blocks.py'))
    ref = json.loads((packet / 'block-results.json').read_text())['corrected']
    inputs, outputs = hashlib.sha256(), hashlib.sha256()
    count = 0
    with path.open('wb') as stream:
        for data in oracle['corpus']():
            raw = oracle['record'](data)
            block = oracle['record'](oracle['model'](data))
            inputs.update(raw)
            outputs.update(block)
            stream.write(raw + block)
            count += 1
    if (count, inputs.hexdigest(), outputs.hexdigest()) != (
        ref['rows'], ref['input_sha256'], ref['reference_sha256']
    ):
        raise ValueError('archived corpus or reference changed')
    print(count, inputs.hexdigest(), outputs.hexdigest())


if __name__ == '__main__':
    generate(Path('research/work-items/transport-lz4-compress-driver-115'), Path(sys.argv[1]))
