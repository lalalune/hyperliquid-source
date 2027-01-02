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
    if not (code[13:24] == bytes.fromhex("488bbf600100004885ff74")):
        raise AssertionError()
    branch = 25 + int.from_bytes(code[24:25], "little", signed=True)
    if not (branch == 30):
        raise AssertionError()
    if not (code[30:37] == bytes.fromhex("488dbd10010000")):
        raise AssertionError()
    for i, dest in [(25, 0x5D350C0), (37, 0x60D5170)]:
        if not (code[i] == 0xE8):
            raise AssertionError()
        rel = int.from_bytes(code[i + 1:i + 5], "little", signed=True)
        if not (START + i + 5 + rel == dest):
            raise AssertionError()
    if not (code[42:49] == bytes.fromhex("488b9de8000000")):
        raise AssertionError()


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (sha256(node).hexdigest() == TARGET):
        raise AssertionError()
    text, = (s for s in sections(node) if s["name"] == ".text")
    fde, = (r for r in fde_extents(node)[1] if r["start"] == START)
    if not (fde["end"] == END and fde["section"] == ".text"):
        raise AssertionError()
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
                if not (trace[:len(expected)] == expected):
                    raise AssertionError()
                if not (trace[len(expected)][0] == "memset"):
                    raise AssertionError()
                if not (trace.count(("call", 0x60D5170, "+0x110")) == 1):
                    raise AssertionError()
                trials += 1
    print("Accepted traces", trials, "rejected instruction mutations", 36)


if __name__ == "__main__":
    main()
