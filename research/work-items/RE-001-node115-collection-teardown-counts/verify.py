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

EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x5d51010 0x5d511ab 411 3032ea2c0c0302a5957ce9d6a169569233022bb4f7097be27b5ff2e9b486d06a', '0x5d55110 0x5d5538d 637 e13146ada32d8ce8c245cbf4525e0d08c48937fc04e4988ebb91bad004402d8e', '0x5d5e5d0 0x5d5e852 642 95079b83b31999423b5dfbbd92ce69902e22fce32b723f904a7bd018b2a9df6c', 'First array 0x5d51055 488b55684885d27432488bb5f00100004883ea01488d045248895568 zero target 0x5d51090', '25 valid walks and 25 insufficient arrays rejected', 'destructor_5d55110_115 exact shape accepted, 3 aliased keys rejected', 'destructor_5d5e5d0_115 exact shape accepted, 2 aliased keys rejected', 'tests/test_destructor_5d55110_115.py and RE-001-destructor-5d55110-115/verify.py', 'checks pass: 24', 'ALL CHECKS PASSED', 'tests/test_destructor_5d5e5d0_115.py and RE-001-destructor-5d5e5d0-115/verify.py', 'checks pass (29 checks)', 'ALL CHECKS PASSED', 'tests/test_composite_teardown_51010_115.py and RE-001-composite-teardown-51010-115/verify.py', '91 checks pass', 'ALL CHECKS PASSED']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')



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
    print("Linux x86-64 node #115", digest)
    text, = [s for s in sections(node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    bounds = {r["start"]: r["end"] for r in fde_extents(node)[1] if r["section"] == ".text"}
    for a, b in ((0x5d51010, 0x5d511ab), (0x5d55110, 0x5d5538d), (0x5d5e5d0, 0x5d5e852)):
        require(bounds[a] == b, "wrong FDE")
        print(hex(a), hex(b), b-a, sha256(node[a+shift:b+shift]).hexdigest())

    # RDX = [RBP+0x68], test RDX, jump over the decrement and store.
    start = 0x5d51055
    code = node[start+shift:0x5d51071+shift]
    require(code.hex() == "488b55684885d27432488bb5f00100004883ea01488d045248895568", "load and store")
    require(start + 9 + code[8] == 0x5d51090, "empty count branch")
    print("First array", hex(start), code.hex(), "zero target", hex(start+9+code[8]))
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
    print(checks, "valid walks and", checks, "insufficient arrays rejected")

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
        print(m.__name__, "exact shape accepted,", len(keys), "aliased keys rejected")


if __name__ == "__main__":
    check()
