"""Compare the actual accept and peer timer users with their archived #115 evidence."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('path', choices=['incoming', 'receive-select'])
parser.add_argument('directory', type=Path)
parser.add_argument('--write', action='store_true')
args = parser.parse_args()
prior = HERE.parent / ('RE-012-node115-'+args.path)
incoming = args.path == 'incoming'
probe = runpy.run_path(str(prior/('check.py' if incoming else 'replay.py')))
check = probe['require']
original = json.loads((prior/'records.json').read_text())
report, raw = probe['compare_all' if incoming else 'replay'](args.directory)
report = json.loads(json.dumps(report, sort_keys=True))
updated = dict(target_sha256=report['target_sha256'], polls=[])
old_raw = bytes.fromhex((prior/'rebuilt.hex').read_text())
new_raw = bytes.fromhex(raw)
if not incoming:
    previous = json.loads((prior/'initialized-driver.json').read_text())
    updated['driver'] = report['driver']
    for new, old in zip(report['driver'], previous, strict=True):
        old['body_sha256'] = new['body_sha256']
    check(previous == report['driver'], 'peer driver operands')
    original['driver'] = previous
for new, old in zip(report['records'], original['records'], strict=True):
    start, size = new['source_offset'], new['source_size']
    body = new_raw[start:start+size]
    check(probe['sha'](body) == new['source_body_sha256'], 'new body')
    before = old['source_offset']
    if new['start'] in (0x2afae20, 0x2cc02d0, 0x2cf08b0):
        check(new['comparison'] is None, 'revisit changed extent')
        updated['polls'].append(dict(start=new['start'], body=body.hex(),
                                     relocations=new['relocations'], symbol=new['symbol']))
        for key in ('source_size', 'source_body_sha256', 'relocations'):
            old[key] = new[key]
    else:
        check(body == old_raw[before:before+old['source_size']], 'unchanged helper')
    old['source_offset'] = start
    print(hex(new['start']), new['end']-new['start'], size, new['source_body_sha256'])
check(original == report, 'target trace, other bodies and comparisons')
output = HERE/(args.path+'.json')
data = json.dumps(updated, indent=2, sort_keys=True)+'\n'
if args.write:
    output.write_text(data)
else:
    check(output.read_text() == data, 'changed dependent poll')

