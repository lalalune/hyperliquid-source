"""Interpret just the #115 UU writer for false, true and absent den in each mode."""
from pathlib import Path
import argparse
import csv
import hashlib
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'RE-005-node115-global-votes'
sys.path.insert(0, str(SOURCE))
import votes

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def recover():
    image = votes.signing.model.load_image(expected=SHA)
    model = votes.signing.Oracle(image)
    with (SOURCE / 'records.tsv').open() as fh:
        previous = {int(r['case']): r for r in csv.DictReader(fh, delimiter='\t') if r['word'] == '110'}
    rows = ['case\tden\tcompact\tnamed']
    for case in (0, 1):
        b, aux = votes.setup(110, case)
        votes.require(b[112] == case and not aux, 'baseline UU flags')
        reference = previous[case]
        for flag, marker in enumerate((0xc2, 0xc3, 0xc0)):
            b[112] = flag
            row = [str(case), str(flag)]
            for named, key in enumerate(('compact', 'named')):
                result = model.wire(110 - 0x86, b, aux, bool(named), False)
                votes.require({0x28ee890, 0x28eea55, 0x25c4d30, 0x25c4d4c} <= model.rig.m.seen,
                              'UU selector and optional Boolean writer')
                votes.require(bytes.fromhex(result) == bytes.fromhex(reference[key])[:-1] + bytes([marker]),
                              'only the final field changes')
                row.append(result)
            rows.append('\t'.join(row))
    return '\n'.join(rows) + '\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = recover()
    target = HERE/'wire.tsv'
    if args.write:
        target.write_text(data)
    votes.require(target.read_text() == data, 'archived wire records')
    print('Linux x86-64 #115', SHA)
    print('12 writer paths, two payloads, den 0/1/2 -> c2/c3/c0, wire.tsv', hashlib.sha256(data.encode()).hexdigest())
