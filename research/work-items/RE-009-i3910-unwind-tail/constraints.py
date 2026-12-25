"""Order-preserving LSDA arrangements under disjoint partial byte observations."""
from itertools import accumulate
from math import comb


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def aligned(data):
    return (len(data) + 3) & ~3


class Interval:
    def __init__(self, width, tables):
        self.tables = tables
        self.width = width
        starts, pos = [], 0
        for table in tables:
            require(table, "missing compiler table")
            starts.append(pos)
            pos += aligned(table)
        self.starts = starts
        require(width >= pos and (width - pos) % 4 == 0, "unaligned or short anchors")
        self.slack = (width - pos) // 4
        self.bound = comb(len(tables) + self.slack, self.slack)
        self.range = range(self.slack + 1)

    def at(self, i, r):
        return self.starts[i] + 4 * r

    def conflicts(self, location, value):
        """A coordinate is allowed inside a candidate table. Only unequal bytes exclude it."""
        require(0 <= location < self.width and 0 <= value <= 255, "out of bounds observation")
        for i, table in enumerate(self.tables):
            for r in self.range:
                off = location - self.at(i, r)
                if 0 <= off < len(table) and table[off] != value:
                    yield i, r

    def paths(self, forbidden):
        """Counts of paths through each state. Each path has nondecreasing slack indices."""
        rows = []
        for i in range(len(self.tables)):
            row = list(accumulate(rows[-1])) if rows else [1 for _ in self.range]
            for r in self.range:
                if (i, r) in forbidden:
                    row[r] = 0
            rows.append(row)
        count = sum(rows[-1])
        suffix = [1 for _ in self.range]
        for i in reversed(range(len(rows))):
            for r in self.range:
                rows[i][r] *= suffix[r]
                if (i, r) in forbidden:
                    suffix[r] = 0
            suffix = list(accumulate(suffix[::-1]))[::-1]
        require(all(sum(row) == count for row in rows), "path count disagreement")
        return count, rows

    def solve(self, observations):
        blocked = {state for p, value in observations.items() for state in self.conflicts(p, value)}
        return self.paths(blocked)

    def unique(self, observations):
        count, paths = self.solve(observations)
        require(count == 1, "no unique LSDA arrangement")
        return [self.at(i, row.index(1)) for i, row in enumerate(paths)]

    def controls(self, observations):
        """Removing or changing one observed byte must re-admit an alternate placement."""
        require(self.solve({})[0] == self.bound, "unconstrained count")
        require(bool(self.slack) == bool(observations), "unnecessary or missing observations")
        checks = []
        for p, value in sorted(observations.items()):
            altered = dict(observations)
            del altered[p]
            count, paths = self.solve(altered)
            require(count > 1, "redundant witness")
            # Find an admitted wrong placement and change only the value at
            # this coordinate so the conflicting table could fit there.
            i, r = next((i, r) for i, r in self.conflicts(p, value) if paths[i][r])
            alt = self.tables[i][p - self.at(i, r)]
            altered[p] = alt
            after = self.solve(altered)[0]
            require(after > 1 and alt != value, "value control")
            checks.append((p, value, count, alt, after))
        return checks

    def certificate(self, observations):
        """Discovery only. Reduce the outside observations to an irredundant subset."""
        remaining = {p: list(self.conflicts(p, val)) for p, val in sorted(observations.items())}
        selected, blocked = {}, set()
        while True:
            count, paths = self.paths(blocked)
            if count == 1:
                break
            require(count > 0 and remaining, "insufficient outside observations")
            # A single byte can lie in only one interval of a given path.
            # Summing the path counts therefore gives the exact reduction.
            reductions = {p: sum(paths[i][r] for i, r in items) for p, items in remaining.items()}
            best = max(reductions, key=reductions.get)
            require(reductions[best] > 0, "ambiguous outside observations")
            selected[best] = observations[best]
            blocked.update(remaining.pop(best))
        for p in reversed(list(selected)):
            trial = dict(selected)
            del trial[p]
            if self.solve(trial)[0] == 1:
                selected = trial
        return selected
