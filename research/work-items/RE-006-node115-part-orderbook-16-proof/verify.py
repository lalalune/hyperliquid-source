"""Compare the integrated crate with static #115 instruction evaluation."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import re014_book_impact_walk_115 as walk

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")


def rust(inputs):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = ["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
               "--manifest-path", ROOT / "src/node115-orderbook/Cargo.toml",
               "--target-dir", tmp, "--message-format=json"]
        libs = {}
        for line in subprocess.check_output(cmd, text=True).splitlines():
            record = json.loads(line)
            if record["reason"] == "compiler-artifact":
                for path in record["filenames"]:
                    if path.endswith(".rlib"):
                        libs[record["target"]["name"]] = path
        exe = Path(tmp) / "probe"
        cmd = ["rustc", "+1.95.0", "--edition=2024", HERE / "probe.rs",
               "-L", f"dependency={tmp}/debug/deps", "-o", exe]
        for name in ("node115_assets", "node115_orderbook"):
            cmd.extend(["--extern", f"{name}={libs[name]}"])
        subprocess.run(cmd, check=True)
        data = "".join("%d %d %d %d\n" % row for row in inputs)
        output = subprocess.check_output([exe], text=True, input=data)
        return [tuple(map(int, row.split())) for row in output.splitlines()]


def fixture(row, kind):
    first, price, size, target = row
    return dict(kind=kind, count=2, target=target, flag=0, cap=2, head=1,
                tree=walk.build_tree(2, walk.Rng(16)),
                arena=[(0, 0, 0, first), (0, 0, 0, size)],
                rows=[(0, 1, 0), (price, 1, 1)])


def inspect(image):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    for start, end in [(0x44d9060, 0x44d9504), (walk.NEXT, 0x37c5ff4),
                       (walk.WALK, 0x46a685c)]:
        assert image.exact_fde(start) == (start, end)
        offset = image.offset(start)
        body = image.blob[offset:offset + end - start]
        ins = {i.address: i for i in decoder.disasm(body, start)}
        assert sum(i.size for i in ins.values()) == len(body)
        print("FDE", hex(start), hex(end), len(body), hashlib.sha256(body).hexdigest())
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP) and start == walk.WALK:
                assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
            if i.address in (0x44d91ec, 0x44d9201, 0x46a64f3, 0x46a64f9,
                             0x46a64fc, 0x46a65c3, 0x46a65c6, 0x46a65cf,
                             0x46a65f8, 0x46a65fb, 0x46a6609, 0x46a6623,
                             0x46a6629, 0x46a674b, 0x46a677b, 0x46a677e,
                             0x46a6788, 0x46a678b, 0x46a67a9, 0x46a6833):
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        if start == 0x44d9060:
            assert [a for a, i in ins.items() if i.mnemonic == "call"
                    and i.op_str == hex(walk.WALK)] == [0x44d91ec, 0x44d9201]
    assert ins[0x46a65fb].mnemonic == "jae" and ins[0x46a65fb].operands[0].imm == 0x46a670c


def main():
    image = walk.load_image(expected=SHA)
    print("node115", SHA, "capstone", cs.__version__)
    inspect(image)
    harness = walk.Harness(image)
    rows = list(itertools.product([0, 1, 3, 9, 10, 2**64 - 1], [10, 2**32 + 1],
                                  [1, 4], [1, 9, 10, 19, 29, 40, 41, 2**32 + 1, 2**34 + 4]))
    outputs = rust(rows + [(3, 10, 4, 0)])
    assert outputs.pop() == (0, 0)
    for kind in ("deque", "btree"):
        reports = prices = 0
        for row, actual in zip(rows, outputs, strict=True):
            result = harness.run_walk(fixture(row, kind))
            assert result["events"] == [("overflow", 0x64935c8)] * actual[1], (row, result)
            assert result["ret"] == actual[0], (row, actual, result)
            reports += actual[1]
            prices += actual[0] != 0
            if row in [(3, 10, 4, 29), (3, 10, 4, 40), (2**64 - 1, 10, 1, 10)]:
                print(kind, row, result, "Rust", actual)
        print(kind, len(rows), "matches", prices, "prices", reports, "reports")
        fault = harness.run_walk(fixture((3, 10, 4, 0), kind))
        assert fault == {"fault": "divide", "events": []}
        print(kind, "zero target", fault, "Rust None (excluded)")
    # Corrupt the unsigned target-reached branch (JAE -> JB) in evaluator memory only.
    patch = walk.eng.mutate_patch(image, 0x46a65fb, 1)
    assert patch == {0x46a65fc: 0x82}
    bad = walk.Harness(image, patch).run_walk(fixture((3, 10, 4, 29), "deque"))
    assert bad.get("fault") == "divide"
    print("mutant", hex(0x46a65fc), "83->82", bad, "detected")


if __name__ == "__main__":
    main()
