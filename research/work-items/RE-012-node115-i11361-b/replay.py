"""Offline #115 first-poll comparison. Run from repository root with python3 -B."""
import sys
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-get-logs-limits"))
import emulate as base
from emulate import x

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SCOPE, TOUCH, ELAPSED = 0x29B30C0, 0x2A35070, 0x5C84210
OBJECT = base.STORE + 16
LOCK = OBJECT + 0x2D0


class Poll(base.Run):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.m
        del m.calls[base.CHARGE]
        m.calls[ELAPSED] = self.elapsed
        hooks = set(m.calls) | set(m.slots)

        class Native:
            def __contains__(self, va):
                return va not in hooks

        m.real = Native()
        self.states = []
        self.answer = None
        step = m.step

        def observe(row):
            pc = step(row)
            if pc == base.CHARGE:
                self.obj = m.regs[x.RDI]
                assert self.obj == OBJECT, hex(self.obj)
                assert m.regs[x.RSI] == base.STATE + 0x582
                assert m.memory.bytes_at(m.regs[x.RSI], 17) == self.ip
                assert m.regs[x.RCX] == 0x6445070
                self.charged = m.memory.read(m.regs[x.RDX], 8)
            elif pc == SCOPE:
                env = m.regs[x.RSI]
                assert [m.memory.read(env+i, 8) for i in (0, 8)] == [OBJECT, base.STATE+0x582]
                assert m.memory.read(m.memory.read(env+16, 8), 8) == self.charged
            elif pc == TOUCH:
                assert m.regs[x.RDI] == OBJECT
            elif pc == 0x2A2D8F1:
                self.answer = m.regs[x.RAX] & 255
            return pc

        m.step = observe

    def lookup(self, m):
        self.ip = bytes([self.case["client"]]) * 17
        super().lookup(m)
        m.memory.put_bytes(OBJECT, bytes(0x300))

    def scan(self, m):
        if m.memory.read(m.regs[x.RSP], 8) not in (0x2A3508B, 0x2A350B4, 0x2A350F2):
            return super().scan(m)
        self.states.append(m.memory.read(LOCK, 1))
        m.keep_rdx = True
        m.regs[x.RAX], m.regs[x.RDX] = 1, len(self.states)

    def elapsed(self, m):
        m.memory.put_bytes(m.regs[x.RDI], bytes(24))


def inspect(image):
    import capstone as cs
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    bodies = {}
    for start, end in [(base.POLL, 0x2A2F0C7), (base.CHARGE, 0x250277A),
                       (SCOPE, 0x29B39E5), (TOUCH, 0x2A3518F)]:
        assert image.fde_ends[start] == end
        off = image.offset(start)
        rows = list(dis.disasm(image.blob[off:off+end-start], start))
        assert rows[-1].address + rows[-1].size == end
        bodies[start] = {i.address: i for i in rows}
        print(f"FDE {start:#x}..{end:#x}")
    for body, site, dest in [(base.POLL, 0x2A2D8EC, base.CHARGE),
                             (base.CHARGE, 0x2502770, SCOPE),
                             (SCOPE, 0x29B3138, TOUCH), (SCOPE, 0x29B38AA, TOUCH)]:
        ins = bodies[body][site]
        assert ins.mnemonic == "call" and int(ins.op_str, 16) == dest
        print(f"{site:#x} {ins.bytes.hex()} call {dest:#x}")
    for body, sites in [(SCOPE, [0x29B38B9, 0x29B38CC]),
                        (TOUCH, [0x2A3509C, 0x2A350E1, 0x2A35115]),
                        (base.POLL, [0x2A2D8A0, 0x2A2D8F1, 0x2A2D8F6])]:
        for site in sites:
            ins = bodies[body][site]
            print(f"{site:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
    assert [i.address for i in bodies[SCOPE].values() if i.mnemonic == "ret"] == [0x29B38CC]
    assert bodies[SCOPE][0x29B38B9].bytes.hex() == "31c0"
    assert bodies[base.POLL][0x2A2D8A0].bytes.hex() == "c1e912"


def target(image, span, client, permit, patches=None):
    poll = Poll(image, patches)
    case = {"name": "range", "client": client, "from": base.HEAD_VALUE-span,
            "to": "latest", "permit": permit}
    result = poll.run(case)
    outcome = result["outcome"]
    if outcome == "error":
        outcome = f'{result["code"]}/{result["message"]}'
    if poll.charged is not None:
        assert {SCOPE, TOUCH, 0x29B38B9, 0x2A35145} <= poll.m.seen
        assert poll.m.memory.bytes_at(OBJECT, 0x300) == bytes(0x300)
    states = "".join(map(str, poll.states)) or "-"
    return f'{result["charge"]} {states} {poll.answer} {result["permit_polls"]} {outcome}'


def main():
    assert __debug__
    image = x.load_image(expected=DIGEST)
    print(DIGEST)
    inspect(image)
    exe = Path("work/i11361-b-range")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", str(HERE/"range.rs"),
                    "-o", str(exe)], check=True)
    print("span client permit | units lock AL polls outcome (target == Rust)")
    for span in (0, 4, 5, 9, 10, 14, 15, 999, 1000, 1001):
        for permit in ("pending", "acquired", "rejected"):
            expected = subprocess.check_output([str(exe), str(span), permit], text=True).strip()
            for client in (1, 254):
                actual = target(image, span, client, None if permit == "pending" else permit)
                assert actual == expected, (span, permit, actual, expected)
            print(span, "01/fe", permit, "|", actual)
    for span in range(1001):
        expected = subprocess.check_output([str(exe), str(span), "pending"], text=True).strip()
        actual = target(image, span, 1, None)
        assert actual == expected, (span, actual, expected)
    print("all 1001 accepted spans matched with permit pending when polled")
    old = base.Run(image).run({"name": "prior-hook", "from": base.HEAD_VALUE-15,
                               "to": "latest", "charge_rejects": True, "permit": "acquired"})
    assert old["code"] == -32005 and old["permit_polls"] == 0
    print("prior forced rejection", old["code"], old["message"], "polls", old["permit_polls"])
    for patch in ({0x29B38B9: 0xB0, 0x29B38BA: 1}, {0x2A2D8A2: 17}):
        bad = target(image, 15, 1, "acquired", patch)
        good = subprocess.check_output([str(exe), "15", "acquired"], text=True).strip()
        assert bad != good
        print("control", hex(min(patch)), bad, "!=", good)


if __name__ == "__main__":
    main()
