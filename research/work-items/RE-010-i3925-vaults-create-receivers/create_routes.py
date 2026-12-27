"""RE-010 #3925. Action 7 through all three #115 routes, two Exchange layouts and the recording sink."""
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parent / "RE-010-i3925-vaults-lifecycle-whole-calls"
sys.path.insert(0, str(CORPUS))
import verify as life
from lifecycle import require, x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROUTES = [(0x60A360, 0x283B2E0, 0x2BDD3B0), (0x927B08, 0x532E770, 0x54A4CB0),
          (0x927C78, 0x532E920, 0x54A45A0)]
ADDRESS = 0x46DBA10


def route(image, table, wrapper, handler):
    def relative(at, base):
        return base + struct.unpack_from("<i", image.blob, image.offset(at))[0]

    def call(at):
        require(image.blob[image.offset(at)] == 0xE8, "direct call")
        return relative(at+1, at+5)

    arm = relative(table+7*4, table)
    require(call(arm+35) == wrapper and call(wrapper+218) == handler, "action 7")
    require(image.exact_fde(handler) == (handler, handler+1794), "handler FDE")
    return arm


class World(life.l.World):
    def __init__(self, image, patches, wrapper, handler):
        super().__init__(image, patches)
        self.wrapper = wrapper
        self.handler = handler
        self.recording = handler == 0x54A45A0
        self.recorder = bytes(0xb70)
        self.events = []
        self.observed = collections.Counter()
        self.slots[0x64e1248] = self.clock_read

    def clock_read(self, c):
        require(c.regs[x.RDI] == 0, "CLOCK_REALTIME")
        self.words(c.regs[x.RSI], 60, 5)
        c.regs[x.RAX] = 0
        self.observed["time"] += 1

    def step(self, row):
        if row.va == self.handler:
            self.observed["handler"] += 1
            require(self.regs[x.RSI] == self.S, "Exchange pointer")
            self.creator, self.request = self.regs[x.RDX], self.regs[x.RCX]
            user, name, desc, usd, fee, nonce = self.args
            require(self.b(self.creator, 20) == user, "creator")
            a = self.request
            require((self.q(a), self.q(a+8)) == (int(fee is not None), fee or 0), "fee")
            for pos, text in ((a+16, name), (a+40, desc)):
                require(self.q(pos+16) == len(text) and self.b(self.q(pos+8), len(text)) == text, "string")
            require((self.q(a+64), self.q(a+72)) == (usd, nonce), "amount and nonce")
        elif row.va == ADDRESS:
            self.observed["address"] += 1
            require(self.regs[x.RSI] == self.creator and self.regs[x.RDX] == self.request, "address inputs")
        return super().step(row)

    def create(self, *args):
        self.args = args
        user, _, _, usd, _, _ = args
        base = self.S
        if self.recording:
            prior = self.b(base, 0x9000)
            self.S = self.new(0x9b70, prior[:0x7c0] + self.recorder + prior[0x7c0:])
        with patch.object(life.l, "CREATE", self.wrapper):
            reply = super().create(*args)
        if self.recording:
            after = self.b(self.S, 0x9b70)
            self.recorder = after[0x7c0:0x1330]
            self.memory.put_bytes(base, after[:0x7c0] + after[0x1330:])
            self.S = base
            ok = isinstance(reply, bytes)
            cap, ptr, count = struct.unpack_from("<QQQ", self.recorder, 0x1008-0x7c0)
            require(count == len(self.events) + int(ok) == self.observed["time"], "create event count")
            require(count <= cap and (not cap or self.live[ptr] == cap*0xf8), "record vector")
            if ok:
                row = ptr + (count-1)*0xf8
                require(self.q(row) == self.q(row+16) == 2, "two users")
                users = self.b(self.q(row+8), 40)
                require(users == user+reply, "creator then vault")
                require(self.q(row+24) == 2**63+3 and self.b(row+48, 20) == reply, "vaultCreate")
                time = self.b(row+0xe8, 12)
                require(time == self.b(base+0x60, 12), "block time")
                self.events.append(f"{usd}\t{users.hex()}\t{self.b(row+24, 44).hex()}\t{time.hex()}")
        return reply


def replay(image, table, wrapper, handler):
    arm = route(image, table, wrapper, handler)
    def world(image, patches):
        return World(image, patches, wrapper, handler)

    lines, events = [], []
    calls = collections.Counter()
    seen = dict(replies=collections.Counter(), words={})
    with patch.object(life.l, "World", world):
        for case in life.scenarios.all_scenarios():
            w, rows = life.run(image, case, seen=seen)
            lines.extend(rows)
            events.extend(w.events)
            calls.update(w.observed)
    expected = json.loads((CORPUS / "records.json").read_text())
    raw = ("\n".join(lines) + "\n").encode()
    require(raw == life.VECTORS.read_bytes(), "lifecycle rows")
    require(hashlib.sha256(raw).hexdigest() == expected["vectors"], "lifecycle digest")
    require(seen["replies"] == expected["replies"], "replies")
    n = sum(v for k, v in seen["replies"].items() if k.startswith("create "))
    require(calls["handler"] == n == 66, "handler calls")
    require(len(events) == (seen["replies"]["create ok"] if handler == 0x54A45A0 else 0), "successes")
    print(hex(table), hex(arm), hex(wrapper), hex(handler), dict(calls), len(lines), expected["vectors"], flush=True)
    return events


if __name__ == "__main__":
    image = x.load_image(expected=SHA)
    require(life.l.r.imports(image)[0x64e1248] == "clock_gettime", "import")
    require(image.exact_fde(ADDRESS) == (ADDRESS, ADDRESS+399), "address bounds")
    print(SHA)
    rows = [event for path in ROUTES for event in replay(image, *path)]
    output = ("\n".join(rows)+"\n").encode()
    path = HERE / "create.tsv"
    if sys.argv[1:] == ["--save"]:
        path.write_bytes(output)
    require(output == path.read_bytes(), "changed ledger records")
    print("recorded", len(rows), hashlib.sha256(output).hexdigest())
