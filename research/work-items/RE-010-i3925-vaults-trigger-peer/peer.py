"""RE-010 #3925. Cancel just one child of a linked trigger pair on #115."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-i3925-vaults-linked-whole-calls"))
import verify as linked

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUT = HERE.parents[2] / "src/hl-node/tests/data/vault_trigger_peer_115.tsv"
require = linked.linked.require


def probe(image, case, child):
    peer = 217 - child
    name = f"child_{child}"
    actions = [op.replace("108,109", str(child)) if op.startswith("children\t") else op for op in case[5]]
    require(sum(a != b for a, b in zip(actions, case[5])) == 1, "one change")
    w, rows = linked.run(image, (name, *case[1:5], actions))
    book = w.books[0]
    live = [(who, w.q(row)) for who, row in w.stored(book)]
    require(live == [(w.who("v0"), peer)], "only the peer survives")
    require(not any(row[0] in (106, child, peer) for row in w.links(book)), "stale links")
    start = rows.index("> transfer\ta1\tv0\t0\t0")
    tail = rows[start:]
    require(tail[1] == "reply\t1a2", "withdrawal")
    require(f"-link\t{peer}\t-\t{child}\t-" in tail, "peer was unlinked")
    require(f"-link\t{child}\t106\t{peer}\t-" in tail, "child was linked")
    require([r.split("\t")[1] for r in tail if r.startswith("-stored\t")] == [str(child)], "exact removal")
    print(name, "ops", len(actions), "remaining", peer, "orders", [r for r in tail if "open\t" in r])
    return rows


if __name__ == "__main__":
    image = linked.linked.x.load_image(expected=SHA)
    print(SHA)
    case, = [c for c in linked.scenarios.directed() if c[0] == "stored_child"]
    rows = probe(image, case, 108) + probe(image, case, 109)
    data = ("\n".join(rows) + "\n").encode()
    if sys.argv[1:] == ["--save"]:
        OUT.write_bytes(data)
    require(data == OUT.read_bytes(), "vector drift")
    print(len(rows), "lines", hashlib.sha256(data).hexdigest())
