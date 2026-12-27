"""Chains of EVM blocks of node #115 whose L1-to-EVM transfers call contracts that use the read precompiles.

The chains are those of RE-011-i3918-system-transactions, whose block builder 0x29a6b90 runs whole in the interpreter,
with a filled L1 state: the height and, by the layout of reads.py, DEXes, balances, stakes and users. The contract of a
token asks its questions during the transfer and stores the answers, with the gas of each. Also here: which addresses the
end of an L1 block (0x2c71250) hands to the builder.
"""
import functools
import importlib.util
import struct
import sys

import reads as R

sys.path.insert(0, str(R.HERE.parent / "RE-011-i3918-system-transactions"))
import scenes as S  # noqa: E402  first: it puts the packets with cases.py on the path
from cases import P, addr, ops  # noqa: E402
from system import SystemChain  # noqa: E402

X, W, require, word, stake, account = R.X, R.W, R.require, R.word, R.stake, R.account
USER, OTHER, THIRD = R.USER, R.OTHER, R.THIRD
HEIGHT = 0x28
# Places of the L1 state in the parameters of the builder, as 0x2c712c0..0x2c71310 fills them.
STATE, DEXES, SPOT, STAKING, USERS = 0, 2, 3, 6, 7
EVM_STEP = (0, 0x3AC0, 0x7C0, 0x80, 0x3AD8, 0xA18, 0xD88, 0x968, 0x4018, 0x4250, 0x670)
STATICCALL, CALL, DELEGATECALL = 0xFA, 0xF1, 0xF4
TOKEN, SYSTEM = 5, S.OTHER                             # not token 0, whose USDC the end of a block compares
SMALL, BIG = S.SMALL, S.BIG


class CoreChain(SystemChain):
    """`core` is the L1 state, and `heights` are those of the L1 blocks that build the blocks."""
    core, heights = None, ()

    def __init__(self, image, *args, **kw):
        super().__init__(image, *args, **kw)
        self.left = list(self.heights)
        layout, core = R.Layout(image, self.mem, self.room), self.core
        at = [self.mem.read(self.block + 8 * i, 8) for i in range(11)]
        for lazy, once in ((R.NO_ACCOUNT, R.NO_ACCOUNT_ONCE), (W.LAZY, W.LAZY_ONCE)):
            self.mem.put_bytes(lazy, struct.pack("<11Q", 0, 8, *[0] * 9))
            self.mem.put_bytes(once, bytes(4))
        layout.dexes(at[DEXES], core)
        layout.stakes(at[STAKING] + 0xF0, core)
        layout.free_stake(at[STAKING], core)
        layout.spot(at[SPOT], core)
        layout.users(at[USERS], core)

    def room(self, data, size=None):
        at = self.m.bump(max(size or 0, len(data), 8))
        self.mem.put_bytes(at, data.ljust(size or len(data), b"\0"))
        return at

    def build(self, lane, time):
        self.mem.write(self.mem.read(self.block + 8 * STATE, 8) + HEIGHT, 8, self.left.pop(0))
        return super().build(lane, time)


def ask(place, suffix, data=b"", words=1, op=STATICCALL, gas=None):
    """Calls the precompile and stores at `place`: success, size of the reply, gas spent, then words of the reply."""
    code = b"".join(ops(P(0), P(0x400 + 32 * i), 0x52) for i in range(words))              # no words of an earlier reply
    code += b"".join(ops(b"\x7f" + data[i:i + 32].ljust(32, b"\0"), P(i), 0x52) for i in range(0, len(data), 32))
    code += ops(0x5A, P(0), P(0), P(len(data)), P(0), *([P(0)] if op == CALL else []), P(suffix), 0x5A if gas is None else P(gas), op)
    code += ops(0x5A, 0x82, 0x03, P(place + 2), 0x55, P(place), 0x55, 0x50, 0x3D, P(place + 1), 0x55, 0x3D, P(0), P(0x400), 0x3E)
    return code + b"".join(ops(P(0x400 + 32 * i), 0x51, P(place + 3 + i), 0x55) for i in range(words))


def price(place, address, op=0x31):
    """Stores what BALANCE, or another opcode, costs for an address at its first use and at the second."""
    use = ops(0x5A, addr(address.to_bytes(20, "big")), op, 0x50, 0x5A, 0x90, 0x03)
    return use + ops(P(place), 0x55) + use + ops(P(place + 1), 0x55)


CORE = R.State("core", [
    "dex", R.asset(b"BTC", 40), R.asset(b"ETH", 3, mark=7_000_000, oracle=5), account(USER, -1_234_567), account(OTHER, 50 * R.USD),
    stake(USER, 3, 2, R.EPOCH + 1, 1, 0), stake(USER, 9, 40), "free %s 1000" % USER.hex(), "pending %s 300 2" % USER.hex(),
    "tokens 3", "balance %s 0 5000 700 0" % USER.hex(), "balance %s 2 %d 1 9" % (USER.hex(), 1 << 63), "user " + THIRD.hex()])


def written():
    """name, code of the token's contract, blocks of (height, lane, seconds)."""
    row = lambda i: 16 * i  # noqa: E731
    yield "height", [
        ask(row(0), 0x0809), ask(row(1), 0x0809, b"\xff" * 40), ask(row(2), 0x0809, op=CALL), ask(row(3), 0x0809, op=DELEGATECALL),
        ask(row(4), 0x0815), ask(row(5), 0x0815, b"\1" * 32)], [(4, SMALL, S.T0), (5, BIG, S.T0 + 60), (6, SMALL, S.T0 + 61)]
    spot = lambda who, token: word(who) + word(token)  # noqa: E731
    yield "spot", [
        ask(row(0), 0x0801, spot(USER, 0), 3), ask(row(1), 0x0801, spot(USER, 2), 3), ask(row(2), 0x0801, spot(USER, 1), 3),
        ask(row(3), 0x0801, spot(OTHER, 0), 3), ask(row(4), 0x0801, spot(USER, 3), 1, gas=30_000),
        ask(row(5), 0x0801, spot(USER, 0)[:63], 1, gas=30_000)], [(4, SMALL, S.T0)]
    yield "gas", [ask(row(i), 0x0809, gas=g) for i, g in enumerate((0, 999, 1_000, 2_055, 2_056, 2_057))] + [
        ask(row(6), 0x0801, spot(USER, 0), 3, gas=7_335), ask(row(7), 0x0801, spot(USER, 0), 3, gas=7_336)], [(4, SMALL, S.T0)]
    prices = [(a, 0x31) for a in (0x0800, 0x0809, 0x0814, 0x0815, 0x07FF, 0x0A, 0x0B, 0x0100)] + [(0x0809, 0x3B), (0x0801, 0x3F)]
    yield "warm", [price(4 * i, *use) for i, use in enumerate(prices)], [(4, SMALL, S.T0)]
    yield "stakes-and-users", [
        ask(row(0), 0x0804, word(USER), 8), ask(row(1), 0x0804, word(OTHER), 2), ask(row(2), 0x0805, word(USER), 4),
        ask(row(3), 0x0810, word(THIRD)), ask(row(4), 0x0810, word(b"\5" * 20))], [(4, SMALL, S.T0)]
    yield "perps", [
        ask(row(0), 0x0806, word(1)), ask(row(1), 0x0807, word(1)), ask(row(2), 0x0806, word(2), gas=30_000),
        ask(row(3), 0x0800, word(OTHER) + word(0), 5), ask(row(4), 0x0813, word(OTHER) + word(1), 5), ask(row(5), 0x080F, word(0) + word(USER), 4),
        ask(row(6), 0x080F, word(1) + word(USER), 1, gas=30_000), ask(row(7), 0x080A, word(0), 8)], [(4, SMALL, S.T0)]


def plain(run):
    """The block harnesses have their own machine, which decodes without the additions of the simulation packets."""
    @functools.wraps(run)
    def wrapped(*args, **kw):
        kept, X.decode = X.decode, R.O.plain_decode
        try:
            return run(*args, **kw)
        finally:
            X.decode = kept
    return wrapped


@plain
def chain(image, name, code, blocks, patches=None):
    """The lines of one chain: those of the system transactions packet, with the L1 state and the heights."""
    gen = importlib.util.spec_from_file_location("system_gen", R.HERE.parent / "RE-011-i3918-system-transactions" / "gen.py")
    G = importlib.util.module_from_spec(gen)
    gen.loader.exec_module(G)
    G.SystemChain = type("Filled", (CoreChain,), dict(core=CORE, heights=[height for height, _, _ in blocks]))
    contract = b"".join(code) + b"\0"
    accounts = {S.HYPE: [0, S.ETHER, b""], S.W: [1, 0, contract]}
    # The gas limit of a small block is 3,000,000.
    queue = [S.erc20(S.MIN, TOKEN, SYSTEM, data=b"", gas=2_900_000)]
    rows = [(lane, time, [], queue, {}) for _, lane, time in blocks]
    lines, out, heights = G.text(name, accounts, {}, {}, {}, rows, image, patches)[0], [], iter(blocks)
    for line in lines:
        if line.startswith("block "):
            out.append("height %d" % next(heights)[0])
        out.append(line)
    return out[:1] + ["core " + line for line in CORE.lines] + out[1:]


@plain
def evm_step(img):
    """The parameters that the end of an L1 block gives the builder of EVM blocks, as offsets in the exchange state."""
    spec = importlib.util.spec_from_file_location("usdc_check", R.HERE.parent / "RE-011-i3918-usdc-check" / "emulate.py")
    E = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(E)
    seen = {}

    class After(E.After):
        def h_builder(self, m):
            seen["at"] = [w - self.at for w in struct.unpack("<11Q", self.mem.bytes_at(m.regs[1], 88))]          # rcx
            super().h_builder(m)
    After(img, E.base()).run_case()
    return tuple(seen["at"])


CONTROLS = (
    ("height at +0x28 -> +0x20 of the state", 0x38E3BA4, 0x28, 0x20, "height"),
    ("token count at +0x38 -> +0x30 of the spot state", 0x38E4B72, 0x38, 0x30, "spot"),
    ("0x0804: offset of the array 0x20 -> 0x40", 0x38E1DE0, 0x20, 0x40, "stakes-and-users"),
    ("0x0806: mark at +0x20 -> +0x0 of the prices", 0x38E79C3, 0x20, 0x00, "perps"),
)


def main(img, compare):
    print("# the read context of an EVM block")
    step = evm_step(img)
    require(step == EVM_STEP, "parameters of the EVM step")
    names = {0: "height at +0x28", 0x7C0: "DEXes", 0x80: "spot", 0xD88: "staking", 0x968: "users", 0xA18: "vaults", 0x4250: "disabled precompiles"}
    for n, param in enumerate(W.builder(img)):
        print("context +%#04x: parameter %d, exchange +%#x (%s)" % (8 * n, param, step[param], names.get(step[param], "not followed")))
    chains = {name: chain(img, name, code, blocks) for name, code, blocks in written()}
    compare("chains.txt", [line for lines in chains.values() for line in lines])
    print("# slots that the contract of the token stored")
    for name, lines in chains.items():
        stored = {}
        for line in lines:
            f = line.split()
            if f[0] == "height":
                print("%s, L1 height %s" % (name, f[1]))
            elif f[0] == "system":
                print("  system transaction: %s" % ("refused" if f[7] == "-" else "success %s, gas %s" % (f[7], f[8])))
            elif f[0] == "S" and bytes.fromhex(f[1]) == S.W:
                stored[int(f[2], 16)] = f[3]
        width = 4 if name == "warm" else 16
        for i in range(max(stored) // width + 1):
            print("  %2d: %s" % (i, " ".join(stored.get(width * i + n, "0") for n in range(max(k % width for k in stored) + 1))))
    print("# controls: one byte of the target changed")
    for name, va, old, new, which in CONTROLS:
        require(img.blob[img.offset(va)] == old, "%#x holds %#x" % (va, img.blob[img.offset(va)]))
        code, blocks = next((code, blocks) for n, code, blocks in written() if n == which)
        require(chain(img, which, code, blocks, {va: new}) != chains[which], "control " + name)
        print("%#x %s: the chain %s differs" % (va, name, which))
