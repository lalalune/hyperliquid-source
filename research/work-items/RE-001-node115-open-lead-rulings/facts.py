"""Facts of node #115 that the rulings cite, read from the binary only (never run, no registry, no owner table).

Uses the FDE reader and instruction decoder of RE-001-node115-function-owners; the first run takes about two minutes, later ones use its
cache under the ignored work/ folder.
"""
import collections, importlib.util, json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')
# Files whose code is inlined into many modules. Their Locations never anchor a module.
SHARED = re.compile(r'(?:base|net_utils|global_constants)/|l1/src/(?:(?:qtys|asset|dex_registry)/|clearinghouse/oracle/oracle\.rs|'
                    r'(?:wire_qty|spot_meta|perp_meta|books|simulate_panic|raw_vlm|scaled_vlm|agent_tracker|nonce_set)\.rs)')


def load_decode():
    spec = importlib.util.spec_from_file_location('open_lead_decode', ROOT / 'research/work-items/RE-001-node115-function-owners/decode.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules['open_lead_decode'] = module  # the decoder starts worker processes
    spec.loader.exec_module(module)
    return module


def module_of(path):
    """l1/src/exchange/end_block.rs -> l1::exchange; node/src/x.rs -> node."""
    m = re.match(r'l1/src/([a-z0-9_]+)', path)
    return 'l1::' + m[1] if m else path.split('/')[0]


class Facts:
    def __init__(self):
        sys.path.insert(0, str(ROOT / 'tools'))
        from catalogue import owner as path_owner
        decode = load_decode()
        self.image, functions = decode.Image(), decode.load()
        components = json.loads((ROOT / 'research/components.json').read_text())['components']
        self.end = {f[0]: f[1] for f in functions}
        self.order = [f[0] for f in functions]
        self.index = {a: i for i, a in enumerate(self.order)}
        self.masked = {f[0]: f[3] for f in functions}
        got = {p: t for p, t in self.image.relative.items() if t in self.end and self.image.inside('.got', p, 8)}
        self.callers, self.callees = collections.defaultdict(set), collections.defaultdict(set)
        self.locations, self.library, self.texts, self.leas = {}, {}, {}, {}
        for va, _, _, _, calls, refs, texts, _, _ in functions:
            for to in [t for _, _, t in calls] + [got.get(t, t) for _, _, t in refs]:
                if to in self.end and to != va:
                    self.callers[to].add(va)
                    self.callees[va].add(to)
            locs, words = set(), {t for _, _, t in texts}
            for _, kind, to in refs:
                if kind != 'branch' and self.image.inside('.data.rel.ro', to, 16):
                    loc = self.image.location(to)
                    if loc:
                        locs.add(loc)
                    elif kind == 'lea' and self.image.slice_at(to):
                        words.add(self.image.slice_at(to))
            self.locations[va] = {x for x in locs if FIRST.match(x[0])}
            self.library[va] = {x for x in locs if not FIRST.match(x[0])}
            self.texts[va] = words
            self.leas[va] = {t for _, kind, t in refs if kind == 'lea' and self.image.inside('.rodata', t)}
        self.component = {p: path_owner(p.replace('/src/', '/', 1), components) for p in {x[0] for s in self.locations.values() for x in s}}
        beside = collections.defaultdict(set)
        for locs in self.locations.values():
            for x in locs:
                beside[x] |= {self.component[y[0]] for y in locs} - {self.component[x[0]]}
        self.travels = {x for x, s in beside.items() if len(s) >= 2}
        self.anchor = {}
        for va, locs in self.locations.items():
            files = {x[0] for x in locs if not SHARED.match(x[0])}
            if len({module_of(f) for f in files}) == 1:
                self.anchor[va] = (module_of(next(iter(files))), sorted(files))

    def loads(self, va, text):
        """True if the function takes the address of this text, alone or at the start of a longer string."""
        raw = text.encode()
        return any(text in t for t in self.texts[va]) or any(
            self.image.inside('.rodata', t, len(raw)) and self.image.read('.rodata', t, len(raw)) == raw for t in self.leas[va])

    def shown(self, va):
        """First-party Locations as file:line; ~ marks one that travels."""
        return sorted({f"{x[0].replace('/src/', '/')}:{x[1]}{'~' if x in self.travels else ''}" for x in self.locations[va]})

    def side(self, va, step, limit=300):
        """The nearest function in one direction whose own Locations lie in one module: (address, distance, module, files)."""
        i = self.index[va] + step
        while 0 <= i < len(self.order) and abs(i - self.index[va]) <= limit:
            if self.order[i] in self.anchor:
                return (self.order[i], abs(i - self.index[va]), *self.anchor[self.order[i]])
            i += step

    def bracket(self, va):
        return self.side(va, -1), self.side(va, 1)

    def leave_one_out(self, limit):
        """(agree, cases, misses) of the bracket rule on functions of l1 whose own module is known."""
        agree = cases = 0
        misses = []
        for va, (module, _) in self.anchor.items():
            low, high = self.bracket(va)
            if module.startswith('l1::') and low and high and max(low[1], high[1]) <= limit and low[2] == high[2]:
                cases += 1
                agree += module == low[2]
                if module != low[2]:
                    misses.append((va, module, low[2]))
        return agree, cases, misses
