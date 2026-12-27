"""#3925. Inspect both directions of #115 client ID tracking across a vault withdrawal."""
from pathlib import Path
import hashlib
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-i3925-vaults-linked-whole-calls"))
import verify as linked

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = linked.linked.require
PEERS = HERE.parents[2] / "src/hl-node/tests/data/vault_trigger_peer_115.tsv"


class World(linked.linked.World):
    reuse = False
    trigger_count = 0
    pending = False

    def call(self, entry, args, *a, **kw):
        if self.pending and entry == self.ENTRY:
            # The original placement input is a 72-byte row. Use the client
            # option of RE-006-node115-whole-match-call/replay.py, place().
            require(entry == 0x58fc770 and args[1] == self.books[0], "wrong placement")
            row = args[2]
            require(self.q(row+16) == (48500, 52500)[self.trigger_count], "trigger price")
            require(self.u(row+50, 1) == 0, "expected no client ID")
            self.trigger_count += 1
            byte = 1 if self.reuse else self.trigger_count
            self.memory.put_bytes(row+50, bytes([1]) + bytes([byte])*16)
            self.pending = False
        return super().call(entry, args, *a, **kw)

    def ids(self):
        # Read both maps independently, including every owner in this book.
        owners = list(self.index_rows(self.books[0]+0x38, 0xa0))
        maps = [sorted((self.b(a+0x88, 20), self.b(r, 16), self.q(r+24))
                       for a in owners for r in self.index_rows(a+way, 32))
                for way in (0, 0x38)]
        require(maps[0] == maps[1], "inconsistent client ID maps")
        require(all(user == self.who("v0") and client == client[:1]*16
                    for user, client, oid in maps[0]), "unexpected owner or key")
        return [(client[0], oid) for _, client, oid in maps[0]]

    def apply(self, f):
        self.pending = f[0] == "trigger"
        result = super().apply(f)
        require(not self.pending, "missing placement")
        if f[0] == "trigger":
            require(result == "ok", "placement refused")
            expected = [(1, 108)] if self.trigger_count == 1 else self.placed_ids()
            require(self.ids() == expected, "wrong placement tracker")
        if self.trigger_count == 2 and f[:4] == ["transfer", "a1", "v0", "0"]:
            require(result == "1a2", "withdrawal failed")
            self.after[f[4]] = self.ids()
        return result

    def placed_ids(self):
        return [(1, 109)] if self.reuse else [(1, 108), (2, 109)]


def run(image, case, children, reuse):
    name = "stored_child" if children == "108,109" else "child_"+children
    actions = [op.replace("108,109", children) if op.startswith("children\t") else op for op in case[5]]

    def setup(*args, **kw):
        world = World(*args, **kw)
        world.reuse = reuse
        world.after = {}
        return world

    w, rows = linked.trading.run(image, (name, *case[1:5], actions), World=setup)
    require(w.trigger_count == 2 and len(actions) == 24, "wrong case")
    require(set(w.after) == {"100000000", "0"}, "missing withdrawal")
    before, after = w.after["100000000"], w.after["0"]
    require(before == w.placed_ids(), "partial withdrawal")
    removed = set(map(int, children.split(",")))
    require(after == [(key, oid) for key, oid in before if oid not in removed], "full withdrawal")
    require(w.ids() == after, "stale final mapping")
    stored = [(who, w.q(row)) for who, row in w.stored(w.books[0])]
    require(stored == [(w.who("v0"), oid) for oid in sorted({108, 109}-removed)], "stored survivors")
    # Adding the IDs must leave every preexisting lifecycle observation intact.
    vector = linked.VECTORS if name == "stored_child" else PEERS
    data = ("\n".join(rows)+"\n").encode()
    require(vector.read_bytes().count(data) == 1, "other observations changed")
    print(name, "reuse" if reuse else "distinct", before, "->", after,
          "rows", len(rows), hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    print(SHA)
    image = linked.linked.x.load_image(expected=SHA)
    case, = [c for c in linked.scenarios.directed() if c[0] == "stored_child"]
    for children in ("108", "109", "108,109"):
        for reuse in (False, True):
            run(image, case, children, reuse)
