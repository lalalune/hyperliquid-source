"""What the read precompiles of node #115 give after its order actions.

The rigs of RE-010-i3919-spot-orders-in-blocks and RE-010-i3919-builder-fees-in-blocks run whole actions, one after
another, on one Exchange in the memory of the interpreter. After each action the callbacks of 0x0801, or of 0x0800,
0x0803, 0x080f and 0x0813, run on that same Exchange. Their context is that of a block of the EVM (blocks.py).

orders.txt has the operations of the rigs. Below each one are the replies that differ from those after the one before:
`<precompile> <user> <token, market or DEX> <reply>`. The users have the letters of the rigs.
"""
import collections
import importlib.util
import struct

import blocks as B
import reads as R

X, W, require, word = R.X, R.W, R.require, R.word
PACKETS = {"spot": "RE-010-i3919-spot-orders-in-blocks", "perps": "RE-010-i3919-builder-fees-in-blocks"}
SCENARIOS = {
    "spot": ("rest-and-cancel", "rest-and-trade", "deployer-share", "own-order", "maker-without-balance", "maker-rebate",
             "sub-account", "random-2"),
    "perps": ("sell-side", "own-order", "reduce-only", "modify", "isolated-taker", "isolated-maker", "margin-10"),
}
# The rig has the tokens 0 to 2, one market and one DEX.
READS = {"spot": [(0x0801, token) for token in range(4)], "perps": [(suffix, 0) for suffix in (0x0800, 0x0803, 0x080F, 0x0813)]}


def packet(kind, name):
    path = R.HERE.parent / PACKETS[kind] / (name + ".py")
    spec = importlib.util.spec_from_file_location("%s_%s" % (kind, name), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def asking(img, rig, world, kind, users):
    """The world of the rig, which asks after each operation and keeps the lines of orders.txt."""
    params, callbacks = W.builder(img), {suffix: W.callback(img, suffix) for suffix, _ in READS[kind]}

    class Asking(world):
        told, last = (), {}

        def start(self, *args):
            super().start(*args)
            # The largest leverage for a withdrawal, as in the blocks of hl-node. Orders do not read it (0x446bde2).
            self.memory.write(self.CH + 0x509, 1, 10)

        def transact(self, line):
            out = super().transact(line)
            replies = {(suffix, user, n): self.ask(suffix, rig.USERS[user], n) for user in users for suffix, n in READS[kind]}
            new = ["%04x %s %d %s" % (*key, reply) for key, reply in replies.items() if self.last.get(key) != reply]
            self.told, self.last = [*self.told, "> " + line, *new], replies
            return out

        def ask(self, suffix, who, number):
            top = self.top
            data = {0x0803: word(who), 0x080F: word(number) + word(who)}.get(suffix, word(who) + word(number))
            context = self.new(0x58, struct.pack("<11Q", *(self.S + B.EVM_STEP[n] for n in params), 0))
            out, given = self.zero(0x40), self.new(len(data), data)
            self.call(callbacks[suffix], (out, context, given, len(data), R.GAS))
            table, first, second, _, used = struct.unpack("<5Q", self.b(out, 40))
            text = self.b(first, second).hex() if table else self.b(second, self.q(out + 0x18)).decode()
            self.top = top
            return "ok %d %s" % (used, text) if table else "error " + text.replace(" ", "_")
    return Asking


def orders(img, patches=None, only=None):
    """The lines of orders.txt."""
    kept, out = X.decode, []
    try:
        for kind, names in SCENARIOS.items():
            rig = packet(kind, "rig")
            scenarios = {scenario[0]: scenario for scenario in packet(kind, "scenarios").scenarios()}
            image, got = rig.load()
            plain = rig.World
            for name in names:
                if only in (None, (kind, name)):
                    _, users, amount, _, *chain = scenarios[name]
                    require(not chain, "a scenario of Mainnet")
                    rig.World = asking(img, rig, plain, kind, users)
                    out += ["scenario %s %s %s %d" % (kind, name, users, amount), *rig.run(image, got, scenarios[name], patches)[1].told]
    finally:
        X.decode = kept
    return out


CONTROLS = (
    ("0x0801: hold at +0x10 -> entry notional at +0x18 of the balance", 0x38E4DC3, 0x08, 0x10, ("spot", "rest-and-cancel")),
    ("0x080f: isolated positions left out", 0x38E3178, 0x01, 0x00, ("perps", "isolated-taker")),
)


def main(img, compare):
    print("# replies after order actions")
    lines = orders(img)
    compare("orders.txt", lines)
    kinds = collections.Counter(line.split()[0] for line in lines)
    print("%d scenarios, %d operations" % (kinds.pop("scenario"), kinds.pop(">")))
    print("changed replies:", ", ".join("0x%s: %d" % row for row in sorted(kinds.items())))
    print("# controls: one byte of the target changed")
    for name, va, old, new, scenario in CONTROLS:
        require(img.blob[img.offset(va)] == old, "%#x holds %#x" % (va, img.blob[img.offset(va)]))
        require(orders(img, {va: new}, scenario) != orders(img, only=scenario), "control " + name)
        print("%#x %s: the replies of %s, %s differ" % (va, name, *scenario))
