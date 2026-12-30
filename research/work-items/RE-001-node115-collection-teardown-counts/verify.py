"""Check node #115 container cleanup against the qword load and zero branch."""
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import composite_teardown_51010_115 as member
import destructor_5d55110_115 as pair
import destructor_5d5e5d0_115 as tree
from elf_index import sections
from fde_extents import fde_extents


def require(ok, label):
    if not ok:
        raise ValueError(label)


def reject(fn, arg):
    try:
        fn(arg)
    except ValueError:
        return
    raise ValueError("unexpected acceptance")


def check():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = sha256(node).hexdigest()
    require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "wrong node")
    print("Linux x86-64 node #115", digest, flush=True)
    text, = [s for s in sections(node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    bounds = {r["start"]: r["end"] for r in fde_extents(node)[1] if r["section"] == ".text"}
    for a, b in ((0x5d51010, 0x5d511ab), (0x5d55110, 0x5d5538d), (0x5d5e5d0, 0x5d5e852)):
        require(bounds[a] == b, "wrong FDE")
        print(hex(a), hex(b), b-a, sha256(node[a+shift:b+shift]).hexdigest(), flush=True)

    # RDX = [RBP+0x68], test RDX, jump over the decrement and store.
    start = 0x5d51055
    code = node[start+shift:0x5d51071+shift]
    require(code.hex() == "488b55684885d27432488bb5f00100004883ea01488d045248895568", "load and store")
    require(start + 9 + code[8] == 0x5d51090, "empty count branch")
    print("First array", hex(start), code.hex(), "zero target", hex(start+9+code[8]), flush=True)
    # Use independent little-endian truncation to derive the native count.
    checks = 0
    for n in (0, 1, 2, 3, 7):
        for high in (-2, -1, 0, 1, 2):
            supplied = (high << 64) + n
            effective = int.from_bytes(supplied.to_bytes(16, "little", signed=True)[:8], "little")
            fields = [member.StringField(str(i), (1 << 64) - 1 + i) for i in range(n)]
            obj = member.CompositeObject(first=fields)
            obj.first_count = supplied
            expected = [("delete", str(i), i) for i in reversed(range(effective))]
            require(member.teardown_composite(obj) == expected + [("rewalk_vacuous",)], "reverse walk")
            require(obj.first_count == (0 if effective else supplied), "count writeback")
            obj = member.CompositeObject(first=fields)
            obj.first_count = supplied + 1
            reject(member.teardown_composite, obj)
            require(obj.first_count == supplied + 1 and not obj.second_end_reset, "refusal mutated state")
            checks += 1
    print(checks, "valid walks and", checks, "insufficient arrays rejected", flush=True)

    class Alias(str):
        pass

    for m, keys in ((pair, ("teardown_list", "inline_list", "strings")), (tree, ("trees", "strings"))):
        row = {key: None for key in keys}
        if m is tree:
            row["trees"] = {0x318: None, 0x2e8: None}
        row["strings"] = {off: m.StringField("inline") for off in m.STRING_OFFSETS}
        require(m.destroy_object(row) == [], "empty object")
        for key in keys:
            other = row.copy()
            other[Alias(key)] = other.pop(key)
            reject(m.destroy_object, other)
        print(m.__name__, "exact shape accepted,", len(keys), "aliased keys rejected", flush=True)


if __name__ == "__main__":
    check()
