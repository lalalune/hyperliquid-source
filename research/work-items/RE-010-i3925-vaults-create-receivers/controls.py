"""#115 action 7. Separate caller checks from the address input and the first name gate."""
from create_routes import ROUTES, SHA, World, life, require, x


class Trace(World):
    def step(self, row):
        if row.va == 0x38D2EF0:
            user, name, desc, usd, fee, nonce = self.args
            pair = self.regs[x.RSI]
            require(self.b(pair, 20) == user and self.q(pair+24) == 0, "creator or fee tag")
            require(self.q(self.request) == int(fee is not None), "original fee changed")
            for pos, text in ((pair+40, name), (pair+64, desc)):
                require(self.b(self.q(pos+8), self.q(pos+16)) == text, "name or description")
            require((self.q(pair+88), self.q(pair+96)) == (usd, nonce), "amount or nonce")
            self.observed["pair"] += 1
        return super().step(row)


def run(image, wrapper, handler, *, length=8, fee=10_000_000_000, nonce=7, patches=None):
    w = Trace(image, patches, wrapper, handler)
    user = bytes([0xb0])*20
    w.open({user: 11_000_000_000})
    w.at(25, 0, 0)
    result = w.create(user, b"a"*length, b"description of it", 400_000_000, fee, nonce)
    require(w.observed["handler"] == 1, "handler")
    require(w.observed["pair"] == w.observed["address"], "address pair")
    return result, w.observed["pair"]


if __name__ == "__main__":
    image = x.load_image(expected=SHA)
    print(SHA)
    for _, wrapper, handler in ROUTES:
        args = image, wrapper, handler
        original, calls = run(*args)
        require(isinstance(original, bytes) and calls == 1, "accepted")
        require(run(*args, fee=10_000_000_001) == (original, 1), "fee affected address")
        require(run(*args, nonce=8)[0] != original, "nonce not used")
        require(run(*args, fee=None)[1] == 1, "missing fee")
        require(run(*args, length=100)[1] == 1, "100 bytes")
        require(run(*args, length=101) == (0x158, 0), "101 bytes")
        branch = handler+0x7c
        inverted = life.inverted(image, branch)
        require(inverted == {branch: 0x73}, "jb instruction")
        require(run(*args, patches=inverted) == (0x158, 0), "name control")
        print(hex(handler), original.hex(), "fee, nonce, 100/101 bytes, rejected jb change at", hex(branch))
