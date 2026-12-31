"""Node #115 0x3bfc7e0. Check the two-level group and token trees as data."""
import hashlib
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "gather", HERE.parent / "RE-008-node115-begin-block-spot-dust-gather/verify.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)
T, X = G.T, G.X
S = 1 << 63
TOP = 2*S-1
# The old token area ends before 48 rows fit. Use an isolated region.
T.TOKENS = T.H + 0x200000
NAMES = [f"user{i}" for i in range(47)]
for j, name in enumerate(NAMES):
    key = T.addr(0x20 + j + int(j >= 0x13))
    if key in T.NAME_OF:
        raise ValueError("duplicate key")
    T.ADDR[name], T.NAME_OF[key] = key, name


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def partition(rows):
    # Three in-order separators and four leaves of between 5 and 11 items.
    n, r = divmod(len(rows) - 3, 4)
    leaves, root = [], []
    first = 0
    for i in range(4):
        stop = first + n + int(i < r)
        need(5 <= stop-first <= 11, "leaf size")
        leaves.append(rows[first:stop])
        if i < 3:
            root.append(rows[stop])
        first = stop + 1
    need(stop == len(rows), "lost row")
    return root, leaves


class Trees(G.Gather):
    def __init__(self, patches=None):
        super().__init__(patches)
        step = self.vm.step

        def trace(row):
            if row.va == 0x3BFC9CD and self.vm.regs[X.RAX]:
                self.visited.append(self.mem.bytes_at(self.vm.regs[X.RAX], 20))
            return step(row)

        self.vm.step = trace

    def token_map(self, at, form, entries, value_size, len_off, **kw):
        if form != "large":
            return super().token_map(at, form, entries, value_size, len_off, **kw)
        need((value_size, len_off) == (24, 0x16A), "balance shape")
        separators, leaves = partition(sorted(entries))
        root = self.own(368 + 96)
        self.leaf(root, separators, 24, len_off)
        for j, rows in enumerate(leaves):
            child = self.own(368)
            self.leaf(child, rows, 24, len_off, (root, j))
            self.q(root + 368 + 8*j, child)
        self.mem.put_bytes(at, struct.pack("<4Q", S, root, 1, len(entries)))

    def group(self, rows):
        # The iterator at 0x37c4430 returns the key at node+96+20*i
        # and the amount at node+8+8*i. The first edge is at +320.
        def fill(node, items):
            for j, (name, amount) in enumerate(items):
                self.mem.put_bytes(node + 96 + 20*j, T.ADDR[name])
                self.q(node + 8 + 8*j, amount)
            self.mem.write(node + 318, 2, len(items))

        keys = [T.ADDR[name] for name, _ in rows]
        need(keys == sorted(set(keys)), "ordered group")
        separators, leaves = partition(rows)
        root = self.own(416)
        fill(root, separators)
        nodes = [root]
        for j, items in enumerate(leaves):
            child = self.own(320)
            fill(child, items)
            self.q(child, root)
            self.mem.write(child+316, 2, j)
            self.q(root+320+8*j, child)
            nodes.append(child)
        self.mem.put_bytes(G.ARG, struct.pack("<4Q", S, root, 1, len(rows)))
        return {node: self.mem.bytes_at(node, self.live[node]) for node in nodes}

    def collect(self, n, count, token, index, high):
        # One account holds n tokens. All other accounts hold just the
        # selected token. None of the group amounts is needed to compute the sum.
        users = []
        for j, name in enumerate(NAMES[:count]):
            if j == index:
                entries = [(i, 100+i+j, i % 5, i*2) for i in range(n)]
                users.append(G.u(name, entries, form="large"))
            else:
                users.append(G.u(name, [(token, j+1, 0, j)]))
        group = [(name, TOP-j if high else 0) for j, name in enumerate(NAMES[:count])]
        tokens = [(str(i).encode(), 2, 8) for i in range(48)]
        s = G.sc("tree", group, users, token=token, px=1_000_000)
        self.build(dict(s, payer="E", price=0, reserve=1, ctx=False, tokens=tokens))
        self.records_in([])
        nodes = self.group(group)
        mem = self.mem
        header = mem.bytes_at(G.ARG, 32)
        exchange = mem.bytes_at(T.EXB, T.EXB_SIZE)
        metadata = mem.bytes_at(T.TOKENS, 0x158*len(tokens))
        before, fees, refs = self.state()
        self.records_out(refs)
        need(set(self.live) == refs | set(nodes), "initial ownership")
        self.alerts, self.order, self.event = [], [], "-"
        self.visited = []
        self.vm.seen.clear()
        self.vm.run(0x3BFC7E0, {X.RDI: T.EXB + 0x80, X.RSI: token, X.RDX: G.ARG, X.RCX: s["px"]})
        need(self.visited == [T.ADDR[name] for name, _ in group], "group traversal")
        after, fees1, refs = self.state()
        rec = self.records_out(refs)
        need(rec == "E{%d}" % token and fees == fees1, "accounting")
        need(not self.alerts and self.event == "-", "unexpected event")
        need(set(self.live) == refs | set(nodes), "final ownership")
        need(all(mem.bytes_at(p, len(data)) == data for p, data in nodes.items()), "group changed")
        need(mem.bytes_at(G.ARG, 32) == header, "group header changed")
        need(mem.bytes_at(T.TOKENS, len(metadata)) == metadata, "token metadata changed")
        for lo, hi in [(0, 0x3F0), (0x438, 0x610), (0x630, T.EXB_SIZE)]:
            need(mem.bytes_at(T.EXB+lo, hi-lo) == exchange[lo:hi], "unrelated exchange write")
        need(len(after) == len(before)+1 == count+1, "user count")
        changed = []
        total = 0
        for (name, _, initial), (who, form, final) in zip(before, after):
            left = [e for e in initial if e[0] != token]
            need(name == who and final == left, "wrong token removed")
            total += sum(e[1] for e in initial if e[0] == token)
            if name == NAMES[index]:
                changed.append((form, len(final)))
        system, _, credit = after[-1]
        need(system == "E" and credit == [(token, total, 0, total if token else 0)], "credit")
        (form, retained), = changed
        seen = self.vm.seen
        need(0x37C4430 in seen and 0x3BFC9C8 in seen, "group iterator")
        removed = 0x3BFCC10 in seen
        need(removed == (0x3902DB0 in seen) == (0x3BFCD5B in seen), "tree removal")
        return (form, retained, total, int(removed), int(0x3DBE740 in seen))


def cases():
    for n in (31, 32, 33, 40, 47):
        root, _ = partition(list(range(n)))
        for count, index in [(32, 0), (33, 8), (47, 46)]:
            for token in [0, *root, n-1, n]:
                yield n, count, token, index


def render():
    runner = Trees()
    lines = ["balances\tusers\ttoken\tspecial\tform\tkept\tamount\ttree_remove\tconverted"]
    for args in cases():
        low = runner.collect(*args, False)
        high = runner.collect(*args, True)
        need(low == high, "argument amounts affected collection")
        lines.append("\t".join(map(str, args + low)))
    return "\n".join(lines) + "\n"


def controls():
    # The same credits and removals can conceal a wrong map representation.
    site = 0x3BFCD5E
    need(G.IMG.blob[G.IMG.offset(site)] == 31, "conversion threshold")
    for n, threshold, form in [(32, 30, "deque"), (33, 32, "btree1")]:
        args = n, 33, 8, 8, False
        good = Trees().collect(*args)
        bad = Trees({site: threshold}).collect(*args)
        need(good[0] == form and bad[0] != form, "representation control")
        need(good[1:4] == bad[1:4] and good[4] != bad[4], "conversion control")
        print(f"limit {threshold}: {good[0]} -> {bad[0]} with {good[1]} entries and credit {good[2]}")
    site = 0x3BFCADC
    need(G.IMG.blob[G.IMG.offset(site)] == 0xEF, "sum operand")
    try:
        Trees({site: 0xFF}).collect(32, 33, 8, 8, False)
    except ValueError as exc:
        need(str(exc) == "credit", "wrong sum control")
    else:
        raise ValueError("undetected sum change")
    print("sum control rejected")


def main():
    root = HERE.parents[2]
    files = [HERE / name for name in ("README.md", "cases.tsv", "verify.py")]
    files.append(root / "src/exchange/tests/dust_tree_115.rs")
    manifest = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n"
        for path in files
    )
    need((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "manifest")
    need(hashlib.sha256(G.IMG.blob).hexdigest() ==
         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "capture")
    for start, end in [(0x3BFC7E0, 0x3BFCF57), (0x37C4430, 0x37C4644), (0x3902DB0, 0x3902F2A)]:
        need(G.IMG.exact_fde(start) == (start, end), "FDE")
    data = render()
    need(data == (HERE / "cases.tsv").read_text(), "replay")
    need(len(data.splitlines()) == 91, "case count")
    print("90 groups with two amount assignments each")
    controls()


if __name__ == "__main__":
    main()
