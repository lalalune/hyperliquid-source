"""Trace clone inputs and released copies in both #115 execution histories."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-node115-gossip-nv-execution"
sys.path.insert(0, str(BASE))
from replay import ARC, JAILED, STAKES, MAX, Trees, require, x

# Only a borrowed, occupied value's temporary clone receives this marker.
# A vacant clone must become live and retain its fixture handle.
MARK = 1 << 32


class Trace(Trees):
    def __init__(self, image):
        super().__init__(image)
        self.hits = Counter()
        self.events = []

    def site(self, m):
        require(self.r(ARC + 16, 1) == 1, "history lock")
        ret = self.r(m.regs[x.RSP], 8)
        self.hits[hex(ret - 5)] += 1
        return ret

    def clone_map(self, m):
        ret = self.site(m)
        require(ret in (0x5ad032e, 0x5ad02c0), "stake map clone site")
        super().clone_map(m)
        if ret == 0x5ad032e:
            self.w(m.regs[x.RDI] + 8, 8, self.clones[-1] | MARK)

    def clone_set(self, m):
        ret = self.site(m)
        require(ret in (0x5acfe4d, 0x5acfec4, 0x5ad0539, 0x5ad03a7), "set clone site")
        super().clone_set(m)
        token = self.clones[-1]
        if ret in (0x5ad0539, 0x5ad03a7):
            token -= 0x10000
            require(token == self.clones[-2], "stake fields came from different snapshots")
        self.events.append(token)
        if ret in (0x5acfe4d, 0x5ad0539):
            self.w(m.regs[x.RDI], 8, self.clones[-1] | MARK)

    def drop_set(self, m):
        ret = self.site(m)
        require(ret in (0x5acff4b, 0x5ad00ab), "set release site")
        it = m.regs[x.RSI]
        token = self.r(it + 16, 8)
        require(self.r(it + 48, 8) == token and self.r(it + 64, 8) == 1, "set cursor")
        self.release(token, ret == 0x5acff4b)
        super().drop_set(m)

    def drop_stake(self, m):
        ret = self.site(m)
        require(ret in (0x5ad01e0, 0x5ad0581), "stake release site")
        ptr = m.regs[x.RDI]
        token = self.r(ptr + 8, 8)
        require(self.r(ptr + 32, 8) == token + 0x10000, "released stake fields")
        self.release(token, ret == 0x5ad01e0)

    def release(self, tagged, duplicate):
        require(bool(tagged & MARK) == duplicate, "copy and eviction confused")
        token = tagged & ~MARK
        require(not duplicate or self.events[-1:] == [token], "copy released late")
        self.events.append(-token)


def measure():
    image = x.load_image()
    worker = Trace(image)
    pinned = json.loads((BASE / "records.json").read_bytes())
    require(x.SHA256 == pinned["target_sha256"], "wrong image")
    for start in (JAILED, STAKES):
        _, end = image.exact_fde(start)
        fde = pinned["fdes"][hex(start)]
        require(end-start == fde["size"] and
                sha256(worker.read_code(start, end-start)).hexdigest() == fde["sha256"], "FDE")
    sequences = []
    for line in (BASE / "cases.jsonl").read_bytes().splitlines():
        init, rows, head, pause, steps, _ = json.loads(line)
        worker.events = []
        report = worker.case(init, rows, head, pause)
        require(report["steps"] == steps, "tagged copy leaked into live state")
        sequences.append(worker.events)
    compact = worker.hits.copy()
    # The original tree replay stops just before conversion to the compact
    # representation. The last detached row has not yet been released there.
    for kind in "JS":
        for key in [*range(65), MAX]:
            worker.events = []
            _, pops, entries = worker.insert(kind, key)
            rows = {i: i+1 for i in range(0, 64, 2)}
            old = key in rows
            token = rows.setdefault(key, 900)
            expected = [token, -token] if old else [token, -rows[min(rows)]]
            require(worker.events == expected and pops == len(rows)-31, "tree event order")
            require(entries == [[k, rows[k]] for k in sorted(rows)[-31:]], "tree retained a temporary")
    return dict(target=x.SHA256, compact_sites=dict(compact),
                tree_sites=dict(worker.hits-compact), events=sequences)


if __name__ == "__main__":
    data = measure()
    lines = "".join(json.dumps(row, separators=(",", ":"), sort_keys=True)+"\n" for row in data.pop("events"))
    records = (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()
    for name, blob in (("events.jsonl", lines.encode()), ("sites.json", records)):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)
    print("RE-012 #3927 node #115", x.SHA256)
    print("Trace cases", len(lines.splitlines()), "tree prefixes", 132)
    print("Compact", data["compact_sites"])
    print("Tree", data["tree_sites"])
