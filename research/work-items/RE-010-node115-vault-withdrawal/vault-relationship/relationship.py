"""Static #115 relationship readback inside the full Vault reader."""
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vault-policy"))
from policy import Policy, check, fields, p, packed, text, user, x  # noqa: E402


class Relation(Policy):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[0x64DF568] = 0x64DF568
        self.slots[0x64DF568] = p.copy  # memmove on child set insertion

    def tree(self, node, height, visited):
        check(0 <= height <= 3 and node not in visited, "tree")
        visited.add(node)
        count = self.memory.read(node + 0xE6, 2)
        check(0 < count <= 11, "child count")
        for i in range(count + 1):
            if height:
                child = self.memory.read(node + 0xE8 + 8 * i, 8)
                yield from self.tree(child, height - 1, visited)
            if i < count:
                yield self.memory.bytes_at(node + 8 + 20 * i, 20).hex()

    def decode(self, data):
        self.sizes = {}
        self.next_address = x.HEAP_BASE + 0x5000
        mem = self.memory
        mem.reset()
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.seen.clear()
        self.error = None
        self.run(p.VAULT, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        check(0x1994CC0 in self.seen, "relationship")
        tag = mem.read(p.OUT, 4)
        if tag == 3:
            if mem.read(p.OUT + 8, 1) == 2 and mem.read(p.OUT + 9, 1) == 0xC1:
                return "marker:c1"
            if mem.read(p.OUT + 8, 1) == 6 and self.error is None:
                length = mem.read(p.OUT + 32, 8)
                check(0 < length < 200, "string length")
                return mem.bytes_at(mem.read(p.OUT + 24, 8), length).decode()
            return self.refusal()
        check(tag in (0, 1, 2) and mem.read(p.CURSOR + 24, 8) == 0, "invalid result")
        if tag != 2:
            return f"ok:{tag}"
        node, height, count = (mem.read(p.OUT + off, 8) for off in (8, 16, 24))
        children = list(self.tree(node, height, set())) if count else []
        check(len(children) == count and children == sorted(set(children)), "child key order")
        return "ok:2:" + ",".join(children)


def parent(children):
    return packed({"childAddresses": children}, True)


def relation(tag, data=None, reverse=False):
    items = {"type": tag}
    if data is not None:
        items["data"] = data
    return packed(dict(reversed(list(items.items()))) if reverse else items, True)


def inputs():
    for name in ("normal", "child", "parent"):
        tag = text(name)
        yield name, relation(tag)
        yield name + "/short", b"\x91" + tag
        for label, data in (("nil", b"\xc0"), ("map", b"\x80"), ("seq", b"\x91\x90"),
                            ("addresses", parent(b"\x92" + user(5) + user(1)))):
            yield name + "/seq/" + label, b"\x92" + tag + data
            yield name + "/direct/" + label, relation(tag, data)
            yield name + "/reversed/" + label, relation(tag, data, True)
        item = relation(tag, parent(b"\x90") if name == "parent" else b"\xc0")
        for key in ("type", "data", "other"):
            yield name + "/extra/" + key, b"\x83" + item[1:] + text(key) + b"\xc0"
    for code in ("00", "01", "02", "03", "d000", "cc01", "a178", "c4056368696c64",
                 "81a56368696c64c0", "810100", "80", "8200c000c0"):
        yield "tag/" + code, relation(bytes.fromhex(code))
    for code in ("80", "90", "c400", "c40100", "c4020000", "c40103", "00", "c0", "c1",
                 "93a56368696c64c001", "81a464617461c0", "82000101c0", "81d00000"):
        yield "outer/" + code, bytes.fromhex(code)
    many = b"\x9e" + b"".join(user(i) for i in range(14, 0, -1))
    for label, children in (
        ("empty", b"\x90"), ("many", many), ("bytes", b"\xc4\x00"),
        ("duplicate", b"\x93" + user(3) + user(1) + user(3)),
        ("pair", b"\x92" + user(3) + user(1)),
        ("address-array", b"\x91\xdc\x00\x14" + bytes(range(20))),
        ("hex", b"\x92" + text("0x" + "fe" * 20) + text("12" * 20)),
        ("short", b"\x91\xc4\x03abc"), ("bad-hex", b"\x91" + text("z0" * 20)),
        ("invalid", b"\x00"), ("map", b"\x80"),
    ):
        for reverse in (False, True):
            yield f"children/{label}/{int(reverse)}", relation(text("parent"), parent(children), reverse)
    item = text("childAddresses") + b"\x90"
    for label, data in (
        ("index", b"\x81\x00\x90"), ("snake", packed({"child_addresses": b"\x90"}, True)),
        ("extra", b"\x82" + item + text("extra") + b"\x00"),
        ("repeat", b"\x82" + item + item),
    ):
        yield "data/" + label, relation(text("parent"), data)


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "target")
    print("target", digest, file=sys.stderr)
    for va in (p.VAULT, 0x1994CC0, 0x2862730, 0x17B8A20, 0x1B30110, 0x28675E0,
               0x1BA0B10, 0x19D5520, 0x1A03FF0, 0x1FC9C30):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {digest}", file=sys.stderr)
    m, seen, counts = Relation(image), set(), Counter()
    originals = {}
    print("case\tvault\tresult")
    for i, (label, value) in enumerate(inputs()):
        row = fields()
        row["relationship"] = value
        data = packed(row, i % 2 == 0)
        outcome = m.decode(data)
        originals[label] = data, outcome
        seen.update(m.seen)
        counts[outcome[:4] if outcome.startswith("ok:") else "refused"] += 1
        print(label, data.hex(), outcome, sep="\t")
    print(dict(counts), file=sys.stderr)
    for va in (0x1AED3FA, 0x1AEF251, 0x286285D, 0x2862C59, 0x2862E56,
               0x1BA109F, 0x19D57BD, 0x19D5950, 0x19D59D3):
        check(va in seen, "missing path", hex(va))
    for va, old, new, label in (
        (0x2867659, 0, 1, "normal"), (0x2867635, 1, 0, "child"),
        (0x286761A, 2, 1, "parent/direct/addresses"),
        (0x19D598F, 20, 16, "children/pair/0"),
    ):
        data, original = originals[label]
        check(image.blob[image.offset(va)] == old, "control moved")
        changed = Relation(image, {va: new}).decode(data)
        check(changed != original, "ineffective control")
        print(f"{va:#x} {old:02x}->{new:02x} {original} -> {changed}", file=sys.stderr)


if __name__ == "__main__":
    main()
