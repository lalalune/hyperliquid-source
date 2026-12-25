"""Run the unchanged comparator on individual links and retain all controls."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0,os.environ['PRIOR'])
from capture import inspect
import review

review.WANTED['drop'] += [0x5828940, 0x5b9ae60]
sys.argv[1:] = ['open=chosen', 'drop=chosen', 'open=root4', 'open=root5', 'open=free']
review.run()


def rows(name, kind='records'):
    result = json.loads((Path(name)/(kind+'.json')).read_text())
    for row in result:
        row['harness'] = 'owned-open-link-' + name
    return result


def save(name, payload):
    Path(name+'.json').write_text(review.text(payload))


save('records', rows('chosen'))
save('helpers', rows('chosen','drop'))
save('controls', {n: rows(n) for n in ('root4','root5','free')})
save('free', inspect(Path('free'), 'open'))
