"""#3925. Value a trading vault on #115 after each operation."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-i3925-vaults-isolated-whole-calls"))
import verify as isolated

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
x, require = isolated.trading.x, isolated.trading.require
AMOUNT = 0x44a9430


class World(isolated.markets.World):
    def open(self, *args):
        super().open(*args)
        self.context = self.zero(24)
        self.words(self.context, self.CH, self.S+0x80, self.S+0x670)
        self.values = []
        self.observations = self.controls = 0
        self.probing = False

    def step(self, row):
        if row.va == AMOUNT and not self.probing:
            ptr = self.regs[x.RDI]
            require(self.b(ptr, 24) == self.b(self.context, 24), "different amount context")
            if self.made and self.b(self.regs[x.RSI], 20) == self.who("v0"):
                self.observations += 1
        return super().step(row)

    def value(self, key):
        amount = self.call(AMOUNT, (self.context, key))
        return (amount ^ (1 << 63)) - (1 << 63)

    def apply(self, fields):
        result = super().apply(fields)
        if self.made:
            self.probing = True
            user = self.who("v0")
            key = self.new(20, user)
            amount = self.value(key)
            for account in self.accounts():
                if self.b(account+0x80, 20) != user:
                    continue
                for asset, _, _, _, size in self.positions(account):
                    if not size:
                        continue
                    row = self.prices + isolated.markets.PRICE*asset
                    for offset, delta in ((0, 0), (0x20, size)):
                        old = self.q(row+offset)
                        self.words(row+offset, old+1)
                        require(self.value(key) == amount+delta, "wrong price word or sign")
                        self.words(row+offset, old)
                    self.controls += 1
            self.probing = False
            self.values.append(amount)
        else:
            self.values.append(None)
        return result


if __name__ == "__main__":
    image = x.load_image(expected=SHA)
    print(SHA)
    rows = []
    output = HERE.parents[2] / "src/hl-node/tests/data/vault_position_equity_115.tsv"
    for case in isolated.scenarios.directed():
        if case[0] not in ("lifecycle", "isolated_short", "three_flag", "isolated_flag_loss"):
            continue
        w, lines = isolated.trading.run(image, case, World=World)
        require(w.observations > 0, "missing reference call")
        require(isolated.VECTORS.read_text().count("\n".join(lines)+"\n") == 1, "changed lifecycle")
        require(w.controls > 0 and len(w.values) == len(case[5]), "incomplete probes")
        print(case[0], len(w.values), "steps,", w.observations, "reference calls,",
              w.controls, "pairs of price controls")
        rows.append("\t".join([case[0]] + ["-" if v is None else str(v) for v in w.values]))
    require(len(rows) == 4, "missing case")
    data = ("\n".join(rows)+"\n").encode()
    if sys.argv[1:] == ["--save"]:
        output.write_bytes(data)
    require(output.read_bytes() == data, "equity mismatch")
