"""Read Vault text, commission and policy bytes through #115 0x1aec430."""
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "follower-balances"))
from balances import Reader  # noqa: E402
from readback import p, x, packed, text, user, clock, check  # noqa: E402


def fields():
    return {
        "name": text("Ex"), "description": text("Description"),
        "create_time": clock("00:00:00"), "vault_user": user(1), "leader": user(2),
        "user_states": b"\x90", "leader_commission": b"\xcb\x3f\xd0" + bytes(6),
        "is_closed": b"\xc2", "lockup_duration": b"\x14", "allow_deposits": b"\xc3",
        "relationship": b"\x81\xa4type\xa6normal",
        "always_close_on_withdraw": b"\xc2", "s": text("D"),
    }


class Policy(Reader):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        check(image.relative()[0x64DF588] == 0x635A7A0, "reallocation slot")
        self.slots[0x635A7A0] = self.resize

    def allocate(self, m):
        super().allocate(m)
        self.sizes[m.regs[x.RAX]] = m.regs[x.RDI]

    def resize(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        check(0 < self.sizes[old] < size, "allocator growth")
        m.regs[x.RDI] = size
        self.allocate(m)
        m.memory.copy(m.regs[x.RAX], old, self.sizes.pop(old))
        m.regs[x.RDI] = old

    def decode(self, data):
        self.sizes = {}
        self.next_address = x.HEAP_BASE + 0x5000
        mem = self.memory
        mem.reset(0x9000)
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.error = None
        self.seen.clear()
        self.run(p.VAULT, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        if mem.read(p.OUT, 8) == 3:
            if mem.read(p.OUT + 8, 1) == 2 and mem.read(p.OUT + 9, 1) == 0xC1:
                # Reserved carries no count or immediate.
                return "marker:c1"
            if mem.read(p.OUT + 8, 1) == 7:
                return "utf8"
            return self.refusal()
        check(mem.read(p.OUT, 8) == 0 and mem.read(p.CURSOR + 24, 8) == 0, "incomplete")

        def string(offset):
            ptr = mem.read(p.OUT + offset, 8)
            size = mem.read(p.OUT + offset + 8, 8)
            check(0 <= size <= 128, "string length")
            return mem.bytes_at(ptr, size).hex() if size else ""

        commission = mem.read(p.OUT + 0x70, 8)
        flags = mem.bytes_at(p.OUT + 0xB4, 4)
        return f"ok:{string(0x28)}:{string(0x40)}:{commission:016x}:{flags.hex()}"


def inputs():
    keys = ("is_closed", "allow_deposits", "always_close_on_withdraw", "s")
    for named in (False, True):
        for bits in range(16):
            row = fields()
            for index, key in enumerate(keys):
                bit = (bits >> index) & 1
                row[key] = text("DU"[bit]) if key == "s" else bytes([0xC2 + bit])
            yield f"bits{bits}", packed(row, named)
        variants = {
            "name": "a0 c40454657374 a1ff c401ff c0",
            "description": "a0 c40454657374 a1ff c401ff c0",
            "leader_commission": "00 ff cfffffffffffffffff ca80000000 cb7ff0000000000000 "
                                 "cbfff8abcdef123456 c2 c0 c1",
            "s": "a145 a7656e61626c6564 a7626c6f636b6564 00 01 02 cc00 cf0000000000000001 "
                 "d000 d001 ff c2 c0 c40144 c40155 c4024455 81a144c0 8101c0 de0001a155c0 "
                 "81a14400 81a155c3 8102c0 80 82a144c0a155c0 90 8180c0 a1ff c401ff c1",
        }
        for key in keys[:3]:
            variants[key] = "00 01 c0 c1 90 a0 cb3ff0000000000000"
        for key, values in variants.items():
            for code in values.split():
                row = fields()
                row[key] = bytes.fromhex(code)
                yield key + ":" + code, packed(row, named)
        for key in (keys[1:] if named else keys[2:]):
            row = fields()
            if named:
                del row[key]
            else:
                row = dict(list(row.items())[:list(row).index(key)])
            yield "absent:" + key, packed(row, named)
    row = fields()
    for key in keys[1:]:
        del row[key]
    yield "all-defaults", packed(row, True)
    for key in ("name", "description", "leader_commission", *keys):
        row = fields()
        del row[key]
        if key not in keys[1:]:
            yield "required:" + key, packed(row, True)
        yield "duplicate:" + key, b"\x8e" + packed(fields(), True)[1:] + text(key) + b"\xc0"


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "target")
    print("target", digest, file=sys.stderr)
    for va in (p.VAULT, 0x1B8DDB0, p.NUMBER, 0x26328C0, 0x3482410, 0x18BA6F0,
               0x18B8180, 0x17B4DB0, 0x2861470, 0x2865780):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {digest}", file=sys.stderr)

    machine, seen, counts = Policy(image), set(), Counter()
    print("case\tvault\tresult")
    originals = {}
    for label, data in inputs():
        result = machine.decode(data)
        seen.update(machine.seen)
        originals[label, data[0]] = data, result
        counts["accepted" if result.startswith("ok:") else "refused"] += 1
        print(label, data.hex(), result, sep="\t")
    print(dict(counts), file=sys.stderr)
    for va in (0x1AED8FE, 0x1AEF133, 0x1AED1E7, 0x1AED0BA, 0x1AECF9A,
               0x1AEF174, 0x1AEF1F6, 0x1AEF891, 0x1AED075, 0x1AEF8C4, 0x2865780):
        check(va in seen, "missing arm", hex(va))
    for va, old, new, key in (
        (0x2865792, 0, 1, ("bits0", 0x8D)),
        (0x28657A0, 1, 0, ("bits8", 0x8D)),
        (0x1AEFB44, 1, 0, ("bits4", 0x9D)),
        (0x1AEFB4D, 1, 0, ("bits8", 0x9D)),
    ):
        check(image.blob[image.offset(va)] == old, "control moved")
        data, original = originals[key]
        changed = Policy(image, {va: new}).decode(data)
        check(changed != original, "ineffective control", hex(va))
        print(f"{va:#x} {old:02x}->{new:02x} {original} -> {changed}", file=sys.stderr)


if __name__ == "__main__":
    main()
