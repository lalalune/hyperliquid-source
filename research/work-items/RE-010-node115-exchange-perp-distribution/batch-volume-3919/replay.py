"""RE-010 #3919. Replay two perpetual volume stores and the next rest threshold."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import sys

PACKETS = Path(__file__).resolve().parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = (1 << 64) - 1


def load(name, packet):
    src = PACKETS / packet / "verify.py"
    print(packet, sha256(src.read_bytes()).hexdigest())
    spec = importlib.util.spec_from_file_location(name, src)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


v = load("lanes", "RE-004-node115-volume-maker-lane-115")
gate = load("entry", "RE-010-node115-exchange-perp-match-entry")
x = v.x
check = v.require


def volume(image, named, side, seed, patches=None):
    case = v.Writer(image, named, side, 0, patches)
    m = case.m
    write = m.memory.write
    write(v.DEX + 0x4e0, 8, v.f64(0.75 if named else 1.25))
    write(v.DEX + 0x58, 8, 17)
    write(v.FILL + 0x240, 8, 50_000)
    write(v.FILL + 0x248, 8, 10_000 if named else 0)
    write(v.FILL + 0x250, 8, 200)
    write(v.FILL + 0x258, 8, 10_000_000)
    write(v.ENTRY + 0x50, 8, seed[0])
    write(v.ENTRY + 0x58, 8, seed[1])
    # Ordinary bid with no builder or referral. Ask stays fee-exempt.
    write(v.FILL + 0x30, 8, 0)
    write(v.FILL + 0x58, 8, v.I64_MIN)
    calls = []

    def fee(cpu):
        check(cpu.regs[x.RDI] == v.STATE and cpu.regs[x.RDX] == 17, "fee key")
        check(case.key(cpu.regs[x.RSI]) == v.USERS[side], "fee user")
        calls.append(cpu.regs[x.RCX] if not calls else "distribute")

    m.calls.update({0x3c1a3f0: fee, 0x3c1ae50: fee})
    m.real |= {0x46a6860}
    m.memory.statics[0x64e4ea8] = 0x4524e40
    m.slots[0x4524e40] = lambda c: calls.append(hex(c.regs[x.RSI]))
    result = case.run()
    check(result["user"] == side, "selected user")
    values = result["after"]["counters"][:2]
    print("named", named, "side", side, seed, "=>", values, calls)
    return values, calls


def main():
    image = gate.p.load()
    check(sha256(image.blob).hexdigest() == TARGET == v.SHA, "target")
    print("Linux x86-64 #115", TARGET)
    slots = image.relative()
    check(slots[0x64e4ea8] == 0x4524e40, "overflow report")
    check(slots[0x64e5ae8] == 0x421a520, "fee exemption")
    check(slots[0x64e5b40] == v.WRITER, "fill drain")
    for va in (0x2c3cb80, 0x2419810, 0x44896f0, 0x23ea310, 0x23ebea0, 0x2a82220):
        lo, hi = image.exact_fde(va)
        data = gate.blob(image, lo, hi - lo)
        print("FDE", hex(lo), hex(hi), sha256(data).hexdigest())
    for pc, dest in ((0x2c3cd21, 0x23ea310), (0x2c3cd5b, 0x2419810),
                     (0x2419ee5, 0x64e5b40), (0x23ea90b, 0x23ebea0),
                     (0x23ede73, 0x2a82220), (0x4485bf0, 0x64e5ae8)):
        opcode = b"\xff\x15" if dest in slots else b"\xe8"
        n = len(opcode) + 4
        data = gate.blob(image, pc, n)
        check(data == opcode + struct.pack("<i", dest - pc - n), hex(pc))
        print("call", hex(pc), data.hex(), hex(dest), "to", hex(slots.get(dest, dest)))
    for pc, raw in (
        (0x24198cc, "4869c610050000"), (0x2419934, "4c8babc8070000"),
        (0x2419ed1, "4c89ef"), (0x4489b38, "0f847f020000"),
        (0x4489e9f, "49894650"), (0x4489ecf, "49894658"),
        (0x2a823ab, "4c8b7550"), (0x2a823af, "488b4558"),
    ):
        check(gate.blob(image, pc, len(raw) // 2).hex() == raw, hex(pc))
        print("instruction", hex(pc), raw)

    v.USERS = (v.USERS[0], bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"))
    seed = (499998750, 2000)
    (scaled, raw), fees = volume(image, False, 0, seed)
    check((scaled, raw, fees) == (500000000, 3250, [1250, "distribute"]), "main")
    check(volume(image, False, 1, (0, 0)) == ((1250, 1250), []), "main exempt")
    check(volume(image, True, 0, (0, 0)) == ((75, 750), [75, "distribute"]), "named")
    check(volume(image, True, 1, (0, 0)) == ((75, 750), []), "named exempt")
    high = (MAX - 3, MAX - 3)
    check(volume(image, True, 1, high) == ((MAX, MAX), ["0x6493948"] * 2), "carry")

    def rest(value, patches=None):
        f = gate.Fixture(count=1000, perp=value)
        reply = gate.Replay(image, patches).probe(0x23ea310, f)
        print("rest", value, reply)
        return int(reply.split()[2])

    check(rest(seed[0]) == rest(scaled - 1) == (1 << 63) + 24, "rejected")
    check(rest(scaled) == 0, "admitted")
    for pc, old, new, start, expected in (
        (0x4489ea2, 0x50, 0x58, (0, 0), (75, 750)),
        (0x4489ed2, 0x58, 0x50, (0, 0), (75, 750)),
        (0x448a212, 0x43, 0x42, high, (MAX, MAX)),
        (0x448a234, 0x43, 0x42, high, (MAX, MAX)),
    ):
        check(gate.blob(image, pc, 1)[0] == old, "source " + hex(pc))
        print("mutation", hex(pc), hex(old), "->", hex(new))
        changed, _ = volume(image, True, 1, start, {pc: new})
        check(changed != expected, "undetected " + hex(pc))
    # Redirect the fee-exempt jump past all volume writes to the epilogue.
    patch = dict(enumerate(struct.pack("<i", 0x448a19b - 0x4489b3e), 0x4489b3a))
    print("mutation 0x4489b38 target -> 0x448a19b")
    case = v.Writer(image, True, 1, 0, patch)
    case.m.run(v.WRITER, {x.RDI: v.DEX, x.RSI: v.FILL, x.RDX: 1, x.RCX: v.STATE})
    after = case.snapshot(case.m.memory)
    print("skipped lookup", case.calls, "counters", after["counters"])
    check(not case.calls and after == case.before, "tag 2 must reach user lookup")
    print("mutation 0x2a82525 0x42 -> 0x43")
    check(gate.blob(image, 0x2a82525, 1) == b"\x42", "gate opcode")
    check(rest(scaled, {0x2a82525: 0x43}) == (1 << 63) + 24, "reversed comparison")


if __name__ == "__main__":
    main()
