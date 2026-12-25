"""#115 typed VaultRelationship payloads before and after the tag."""
import hashlib
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vault-relationship"))
from relationship import Relation, check, fields, p, packed, parent, relation, text, user, x  # noqa: E402


class Payload(Relation):
    def refusal(self):
        mem = self.memory
        if mem.read(p.OUT + 8, 1) != 7:
            return super().refusal()
        start = mem.read(p.OUT + 16, 8)
        present = mem.read(p.OUT + 24, 1)
        check(present in (0, 1), "error length option")
        length = mem.read(p.OUT + 25, 1) if present else "none"
        return f"utf8:{start}:{length}"


def inputs():
    for label, value in (
        ("bad", b"\xa1\xff"), ("prefix", b"\xa3ab\xff"), ("short", b"\xa2\xe2\x82"),
        ("text", text("abc")), ("empty-bin", b"\xc4\x00"), ("fixext", b"\xd4\x01\xff"),
    ):
        yield f"address/{label}", "parent", parent(b"\x91" + value)
        yield f"set/{label}", "parent", parent(value)
        for kind in ("normal", "child", "parent"):
            yield f"{kind}/{label}", kind, value
    for n in (19, 20, 21):
        yield f"raw/{n}", "parent", parent(b"\x91" + bytes([0xA0 | n]) + b"\xff" * n)
    for label, value in (
        ("ascii", text("0" * 20)), ("hex", text("0x" + "AA" * 20)),
        ("bin", user(3)), ("array", b"\xdc\x00\x14" + bytes(range(20))),
        ("negative", b"\xd4\xff\x02"), ("empty", b"\xc7\x00\x01"),
        ("ext20", b"\xc7\x14\x02" + bytes(20)),
        ("str8", b"\xd9\x14" + b"\xff" * 20),
        ("str16", b"\xda\x00\x13" + b"\xff" * 19),
        ("str32", b"\xdb\x00\x00\x00\x15" + b"\xff" * 21),
    ):
        yield f"address/{label}", "parent", parent(b"\x91" + value)
    same = b"\xb4" + b"\xff" * 20
    yield "mixed", "parent", parent(b"\x94" + same + user(1) + text("ff" * 20) + user(0))


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "digest")
    check(image.relative()[0x64DFCA8] == 0x16815E0, "UTF-8 slot")
    print("target", digest, file=sys.stderr)
    for va in (p.VAULT, 0x2862730, 0x17FB290, 0x16815E0, 0x1FC9C30, 0x1FEC5F0,
               0x2125310, 0x1FEED00, 0x1A03FF0, 0x26F9B00, 0x26FA180):
        a, b = image.exact_fde(va)
        start = image.offset(a)
        raw = hashlib.sha256(image.blob[start:start + b - a]).hexdigest()
        print(f"{a:#x}..{b:#x} {raw}", file=sys.stderr)

    machine = Payload(image)
    counts, originals = Counter(), {}
    print("case\tvault\tresult")
    for i, (name, tag, data) in enumerate(inputs()):
        for buffered in (False, True):
            key = name + ("/buffered" if buffered else "/direct")
            item = relation(text(tag), data, buffered)
            raw = packed({**fields(), "relationship": item}, i % 2 == 0)
            result = machine.decode(raw)
            seen = machine.seen
            check((0x2862962 in seen) == buffered, "wrong payload order", key)
            if name.startswith(("address/", "raw/")) or name == "mixed":
                path = ({0x2862E56, 0x1FCA0AD, 0x1FEC75B, 0x1FEED00} if buffered else
                        {0x2862C59, 0x1BA109F, 0x19D57BD, 0x1A03FF0})
                check(path <= seen, "wrong address path", key)
            if name == "address/bad":
                path = ({0x17FB800, 0x17FB80E, 0x1FEEE3D, 0x1FEEEA3} if buffered else
                        {0x1A04515, 0x1A04544, 0x1A0467F})
                check(0x16815E0 in seen and path <= seen, "UTF-8 route")
            if name == "address/fixext" and buffered:
                check({0x212537B, 0x1FEEEB7} <= seen, "extension route")
            counts["accepted" if result.startswith("ok:") else "refused"] += 1
            originals[key] = raw, result
            print(key, raw.hex(), result, sep="\t")
    print(dict(counts), file=sys.stderr)
    for va, old, new, key in (
        (0x17FB80F, 13, 15, "address/ascii"),
        (0x21253FF, 20, 19, "raw/20"),
        (0x212531F, 19, 18, "address/negative"),
    ):
        check(image.blob[image.offset(va)] == old, "control moved")
        mutant = Payload(image, {va: new})
        raw, before = originals[key + "/buffered"]
        altered = mutant.decode(raw)
        check(before != altered, "ineffective control")
        raw, direct = originals[key + "/direct"]
        check(mutant.decode(raw) == direct, "affected direct arm")
        print(f"{va:#x} {old:02x}->{new:02x} {key} {before} -> {altered}", file=sys.stderr)


if __name__ == "__main__":
    main()
