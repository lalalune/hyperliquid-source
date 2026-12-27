"""RE-001, static check of the embedded member call of holder 0x5d5b3a0."""
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from object_destructor_5b3a0_115 import Holder, destruct  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x5D5B3A0
END = 0x5D5B4B7


def check_edges(code):
    # mov 0x160(%rdi), %rdi / test %rdi,%rdi / je short
    assert code[13:24] == bytes.fromhex("488bbf600100004885ff74")
    branch = 25 + int.from_bytes(code[24:25], "little", signed=True)
    assert branch == 30
    assert code[30:37] == bytes.fromhex("488dbd10010000")
    for i, dest in [(25, 0x5D350C0), (37, 0x60D5170)]:
        assert code[i] == 0xE8
        rel = int.from_bytes(code[i + 1:i + 5], "little", signed=True)
        assert START + i + 5 + rel == dest
    assert code[42:49] == bytes.fromhex("488b9de8000000")


EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86-64 node 115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x5d5b3a0 0x5d5b4b7 279 92eafd533036492b186f9ad5b55a0f00ab1e22702d013b8fa2901c98789dc8b6', 'Branches and calls 488bbf600100004885ff7405e8029dfdff488dbd10010000e8a69d3700488b9de8000000', 'Accepted traces 68 rejected instruction mutations 36', 'excerpt lines verified byte-for-byte: 64', 'census for 0x5d5b3a0: 1 sites, as recorded', 'model tests passed: 10', 'ALL CHECKS PASSED']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha256(node).hexdigest() == TARGET
    text, = (s for s in sections(node) if s["name"] == ".text")
    fde, = (r for r in fde_extents(node)[1] if r["start"] == START)
    assert fde["end"] == END and fde["section"] == ".text"
    off = START - text["address"] + text["offset"]
    code = node[off:off + END - START]
    check_edges(code)
    print("Linux x86-64 node 115", TARGET)
    print(hex(START), hex(END), len(code), sha256(code).hexdigest())
    print("Branches and calls", code[13:49].hex())
    for i in range(13, 49):
        bad = bytearray(code)
        bad[i] ^= 1
        try:
            check_edges(bad)
        except AssertionError:
            continue
        raise AssertionError(i)
    trials = 0
    for prior in (None, "owner"):
        prefix = [] if prior is None else [("release", 0x5D350C0, "+0x160")]
        for flag in (False, True):
            for size in range(17):
                nodes = [str(i) for i in range(size)]
                holder = Holder(member_160=prior, member_110=flag, nodes=nodes)
                trace = destruct(holder)
                expected = prefix + [("call", 0x60D5170, "+0x110")]
                expected.extend(("free_node", 0x63F0D80, 24, n) for n in nodes)
                assert trace[:len(expected)] == expected
                assert trace[len(expected)][0] == "memset"
                assert trace.count(("call", 0x60D5170, "+0x110")) == 1
                trials += 1
    print("Accepted traces", trials, "rejected instruction mutations", 36)


if __name__ == "__main__":
    main()
