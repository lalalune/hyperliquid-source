"""Turn the scan of node #115 into one record per function: callers, callees, address references, Locations, type and field names.

Nothing here reads the registry. The rules import only this module.
"""
import bisect, collections, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scan  # noqa: E402

KIND = r'(?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum|variant)'
COUNTED = re.compile(KIND + r' ([A-Z]\w*)(?:::(\w+))? with \d+ elements?')
PLAIN = re.compile(KIND + r' ([A-Z]\w*)(?:::(\w+))?')
IDENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
FIRST = re.compile(r'(?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/')
PATHY = re.compile(r'(?:l1|node|base|net_utils|db|evm_rpc|info_server|global_constants)::[\w:]+')


def scan_lines(image, start, end):
    """(address, size, mnemonic, operands) of every instruction"""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return md.disasm_lite(image.read('.text', start, end - start), start)


class Binary:
    def __init__(self):
        self.rows, self.other = scan.load()
        self.image = im = scan.Image()
        self.starts = [r.start for r in self.rows]
        self.row = {r.start: r for r in self.rows}
        self.end = {r.start: r.end for r in self.rows}
        self.size = {r.start: r.end - r.start for r in self.rows}
        got = im.sections['.got']
        inside_got = lambda a: got[0] <= a < got[0] + got[2]  # noqa: E731
        self.callers, self.callees = collections.defaultdict(set), collections.defaultdict(set)
        self.takes, self.taken = collections.defaultdict(set), collections.defaultdict(set)  # address of a function in code
        self.midcalls, self.outside = [], collections.Counter()
        self.data_users = collections.defaultdict(set)  # .data.rel.ro address -> functions that use it
        for r in self.rows:
            for _, kind, to in r.calls:
                if kind.startswith('got'):
                    to = im.relative.get(to)
                    if to is None:
                        self.outside['import or data pointer'] += 1
                        continue
                if to not in self.end:
                    home = self.containing(to)
                    if home is None:
                        self.outside['outside every .text frame record'] += 1
                        continue
                    if home != r.start:
                        self.midcalls.append((r.start, to, home))
                    to = home
                if to != r.start:
                    self.callers[to].add(r.start)
                    self.callees[r.start].add(to)
            for _, kind, to, _ in r.refs:
                if kind == 'mem' and inside_got(to):
                    to = im.relative.get(to)
                if to in self.end:
                    if to != r.start:
                        self.taken[to].add(r.start)
                        self.takes[r.start].add(to)
                elif to is not None and im.inside('.data.rel.ro', to):
                    self.data_users[to].add(r.start)
        self._slots()
        self._names()

    def containing(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.rows[i].end else None

    def _slots(self):
        """Pointers to functions in data. A slot belongs to the nearest object at or before it (512 bytes) that code refers to."""
        im = self.image
        heads = sorted(self.data_users)
        self.slots, self.slot_users = collections.defaultdict(list), collections.defaultdict(set)
        self.tables = collections.defaultdict(set)  # object -> functions in it
        got = im.sections['.got']
        for place, to in im.relative.items():
            if to not in self.end or got[0] <= place < got[0] + got[2]:
                continue
            self.slots[to].append(place)
            i = bisect.bisect_right(heads, place) - 1
            if im.inside('.data.rel.ro', place) and i >= 0 and place - heads[i] <= 512:
                self.slot_users[to] |= self.data_users[heads[i]]
                self.tables[heads[i]].add(to)

    def _raw(self, va):
        """The derive text that starts at a .rodata address; its own form gives its end."""
        if not self.image.inside('.rodata', va, 8):
            return None
        base, off, length, _ = self.image.sections['.rodata']
        b = self.image.read('.rodata', va, min(160, base + length - va))
        m = COUNTED.match(b.decode('latin1'))
        return m[0] if m else None

    def _names(self):
        im = self.image
        self.locations, self.types, self.names, self.texts = {}, {}, {}, {}
        slices, locs, raws, runs = {}, {}, {}, {}
        for r in self.rows:
            where, types, names, texts = [], [], list(r.inline), list(r.texts)
            for _, kind, to, count in r.refs:
                if im.inside('.data.rel.ro', to, 16):
                    if to not in locs:
                        locs[to], slices[to] = im.location(to), im.slice_at(to)
                    if locs[to]:
                        where.append(locs[to])
                    elif slices[to]:
                        texts.append(slices[to])
                        if kind == 'lea' and count > 1 and IDENT.fullmatch(slices[to]):
                            run = []
                            while len(run) < count and (t := im.slice_at(to + 16 * len(run))) and IDENT.fullmatch(t):
                                run.append(t)
                            if len(run) == count or len(run) > 1:
                                runs[to] = max(runs.get(to, ()), tuple(run), key=len)
                                names += run
                elif kind == 'lea':
                    if to not in raws:
                        raws[to] = self._raw(to)
                    if raws[to]:
                        texts.append(raws[to])
            for t in texts:
                m = COUNTED.fullmatch(t) or PLAIN.fullmatch(t)
                if m:
                    types.append(m[1] + ('::' + m[2] if m[2] else ''))
                elif IDENT.fullmatch(t):
                    names.append(t)
            self.locations[r.start] = tuple(dict.fromkeys(where))
            self.types[r.start] = tuple(dict.fromkeys(types))
            self.names[r.start] = tuple(dict.fromkeys(names))
            self.texts[r.start] = tuple(dict.fromkeys(t for t in texts if not IDENT.fullmatch(t) and not PLAIN.match(t)))

    def first_party(self, va):
        return [x for x in self.locations[va] if FIRST.match(x[0])]
