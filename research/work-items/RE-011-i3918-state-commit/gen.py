"""commits.txt: cases of the transaction packet and new ones in its line format, with an `h` line for the hashes before the
first and after every transaction."""
import importlib.util
from pathlib import Path

from commit import Node, Store, keccak256  # first: it puts the transaction packet on the path
import cases as K
from cases import A, C, D, E, ETHER, P, STORE, addr, call, ops, tx

spec = importlib.util.spec_from_file_location("transaction_gen", Path(K.__file__).with_name("gen.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
DRAWN = 150
NEAR = E[:19] + b"\0"                           # differs from E in the last byte
RICH = {A: [0, ETHER, b""], NEAR: [0, 1, b""]}


class Committed(Node):
    """A Node whose commit is the target's own."""
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.store, self.seen, self.steps = None, [], []

    def transact(self, t):
        if self.store is None:
            self.store = Store(self)
            self.seen.append(self.store.hashes())
        out = super().transact(t)
        self.seen.append(self.store.hashes())
        self.steps.append(self.store.log[:])
        self.store.log.clear()
        return out


def line(hashes):
    return "h " + " ".join("%d %d %s" % h for h in hashes)


def text(case, image, patches=None):
    base.Node = Committed
    rows, n = base.text(case, image, patches)
    out, seen = [], iter(n.seen)
    for row in rows:
        if row.startswith("tx "):
            out.append(line(next(seen)))
        out.append(row)
    out.append(line(next(seen)))
    return out, n


def own():
    slots = {(E, 1): 42, (E, 2**256 - 1): 7, (NEAR, 1): 5, (D, 3): 9}
    make = lambda name, accounts, storage, txs: K.case(name, txs, accounts={**RICH, **accounts}, storage=storage)  # noqa: E731
    touch = {C: [1, 0, call(0xF1, E, 50_000)], D: [1, 0, call(0xFA, E, 50_000)]}
    yield make("emptied-with-slots", {E: [0, 0, b""]}, slots, [tx(E), tx(E, nonce=1, value=3), tx(E, nonce=2)])
    yield make("missing-with-slots", {}, slots, [tx(E)])
    yield make("emptied-by-call", {E: [0, 0, b""], **touch}, slots, [tx(C)])
    yield make("emptied-by-staticcall", {E: [0, 0, b""], **touch}, slots, [tx(D)])
    yield make("funded-with-slots", {}, slots, [tx(E, value=1), tx(E, nonce=1)])
    yield make("read-with-slots", {C: [1, 0, ops(addr(E), 0x31, 0x50)]}, slots, [tx(C)])
    yield make("slots", {C: [1, 0, ops(P(5), STORE(0), P(0), STORE(1), P(7), STORE(2), P(8), STORE(3))]},
               {(C, 1): 1, (C, 2): 7, (C, 3): 2**256 - 1}, [tx(C), tx(C, nonce=1)])
    yield make("same-code-twice", {C: [1, 0, b"\1\2"], D: [4, 0, b"\1\2"]}, {}, [tx(None, data=ops(P(0x0102), P(0), 0x52, P(2), P(30), 0xF3)),
                                                                             tx(None, nonce=1, data=ops(P(0x0103), P(0), 0x52, P(2), P(30), 0xF3))])

    # BLAKE3 hashes 1,024 bytes at a time: code around one and two of those, 32 bytes of hash before it
    for size in (991, 992, 993, 2015, 2016, 2017, 5000):
        yield make("code-%d" % size, {C: [1, 0, bytes(range(256)) * 20]}, {}, [tx(None, gas=3_000_000 // 2, data=K.deploy(bytes([1 + i % 200 for i in range(size)])))])


def every():
    return [*own(), *K.written(), *K.drawn(DRAWN)]


__all__ = ["every", "own", "text", "keccak256"]
