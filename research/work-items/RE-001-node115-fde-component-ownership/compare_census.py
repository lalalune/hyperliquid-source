#!/usr/bin/env python3
"""Measure the ownership rules used by the two published #115 censuses.

The packets RE-001-node115-component-denominators and
RE-001-node115-vtable-residual-attribution label functions by these rules:

  location  references first-party Locations: owned by those files' components
  library   references only other Locations: dependency code
  callers   every caller is dependency code: dependency code; every caller
            belongs to one component: that component (repeated to a fixpoint)

Ten-fold hold-out: hide a tenth of the reviewed windows, apply the rules to
everything else, and compare the hidden windows with their reviewed identity.
Writes census-comparison.json with --write; the registry grows, so its counts
are a snapshot.
The reference graph is ownership.py's. Vtable co-membership is not tested.
"""
import collections, importlib.util, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import ownership as own  # noqa: E402

CENSUS = own.ROOT / 'research/work-items/RE-001-node115-component-denominators'
DEP = 'dependency'
FOLDS = 10


def census_map():
    spec = importlib.util.spec_from_file_location('component_denominators_115', CENSUS / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.map_source_path_to_component


def predict(seeds, located, files, incoming, outgoing):
    """Return {function: (rule, owners)} from seeds plus the three rules."""
    label = {s: ('seed', {name}) for s, name in seeds.items()}
    for start in files:
        if start not in label:
            names = located.get(start)
            label[start] = ('location', set(names)) if names else ('library', {DEP})
    queue = collections.deque(sorted({t for s in label for t in outgoing.get(s, ())}))
    while queue:
        start = queue.popleft()
        callers = incoming.get(start, ())
        if start in label or not callers or not all(c in label for c in callers):
            continue
        owners = set().union(*(label[c][1] for c in callers))
        if len(owners) == 1:
            label[start] = ('callers', owners)
            queue.extend(sorted(outgoing.get(start, ())))
    return label


def compare(workers=8):
    components = json.loads((own.ROOT / 'research/components.json').read_text())['components']
    windows = own.load_registry(own.ROOT)['windows']
    image, fdes, rows = own.graph(workers)
    old = census_map()
    mapping = {p: [old(p), own.component(p, components)] for p in sorted(set(image.locations().values()))}
    _, incoming, _, files, _ = own.classify(image, fdes, rows, components, windows)
    outgoing = collections.defaultdict(set)
    for start, callers in list(incoming.items()):
        for caller in callers:
            outgoing[caller].add(start)
    located = own.location_functions(fdes, files, components)
    extent = dict(fdes)
    reviewed = {w['start']: DEP if w.get('dependency') else w['component'] for w in windows
                if w.get('comparison_mode') != 'extent-mismatch' and extent.get(w['start']) == w['end']}
    order = sorted(reviewed)
    table = collections.defaultdict(collections.Counter)
    for fold in range(FOLDS):
        hidden = order[fold::FOLDS]
        gone = set(hidden)
        label = predict({s: n for s, n in reviewed.items() if s not in gone}, located, files, incoming, outgoing)
        for start in hidden:
            true = reviewed[start]
            rule, owners = label.get(start, ('none', set()))
            if not owners:
                key, outcome = 'no rule applies', 'dependency' if true == DEP else 'first-party'
            else:
                guess = next(iter(owners)) if len(owners) == 1 else 'several'
                key = f"{rule}: {'dependency' if guess == DEP else 'several components' if guess == 'several' else 'one component'}"
                outcome = ('correct' if guess == true else 'includes it' if true in owners else
                           'actually dependency' if true == DEP else
                           'actually first-party' if guess == DEP else 'actually another component')
            table[key][outcome] += 1
    return {'mapped_differently': {p: pair for p, pair in mapping.items() if pair[0] != pair[1]},
            'reviewed_windows': len(reviewed), 'hold_out': {k: dict(sorted(v.items())) for k, v in sorted(table.items())}}


if __name__ == '__main__':
    text = json.dumps(compare(), indent=1) + '\n'
    if '--write' in sys.argv[1:]:
        (PACKET / 'census-comparison.json').write_text(text)
    print(text, end='')
