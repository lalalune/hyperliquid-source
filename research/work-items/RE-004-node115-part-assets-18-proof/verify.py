"""RE-004 #3908. From checkout root, python3 -B <packet>/verify.py."""
import collections
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, str(Path("tools").resolve()))
import quantities_dispatch115 as q

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = 2**64 - 1
START = 0x22B3160


def inspect(image, start, end):
    assert image.exact_fde(start) == (start, end)
    data = image.blob[image.offset(start):image.offset(end)]
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == end - start
    print(hex(start), hex(end), len(ins), "instructions", hashlib.sha256(data).hexdigest())
    if start == START:
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def observed(harness, case, fail=False):
    pdi, a, b = case
    kind, out, events, ids, _ = harness.run_range(dict(
        seed=b"assets18", r_scale=pdi, range_a=a, r_end=b, alloc_fail=fail))
    if kind == "ret":
        assert ids is not None, "ret without ids"
        assert q.u64(out, 0) == q.u64(out, 16) == len(ids)
    else:
        assert kind in ("panic:alloc-error", "panic:mul", "panic:add") and ids is None
    return kind, events, ids


def rust(cases):
    # Only link and run independent project Rust. Use one line per input.
    driver = r"""
use node115_assets::Pdi;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let pdi = Pdi(words.next().unwrap());
        match pdi.perp_range(words.next().unwrap(), words.next().unwrap()) {
            None => print!("none"),
            Some(v) => for id in v { print!("{} ", id.raw()); },
        }
        println!();
    }
}
"""
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "debug"
        exe = Path(tmp) / "compare"
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                        "--quiet", "--manifest-path", "src/node115-assets/Cargo.toml",
                        "--target-dir", tmp], check=True)
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-", "--extern",
                        f"node115_assets={lib}/libnode115_assets.rlib",
                        "-L", f"dependency={lib}/deps", "-o", exe],
                       input=driver, text=True, check=True)
        inputs = "".join(f"{p} {a} {b}\n" for p, a, b in cases)
        lines = subprocess.check_output([exe], text=True, input=inputs).splitlines()
        return [None if s == "none" else list(map(int, s.split())) for s in lines]


def main():
    if not __debug__:
        raise RuntimeError("enable assertions")
    image = q.load_image(expected=SHA)
    print("RE-004 #3908 node #115", SHA)
    print("Capstone", cs.__version__, subprocess.check_output(
        ["rustc", "+1.95.0", "-V"], text=True).strip())
    body = inspect(image, START, 0x22B3298)
    caller = inspect(image, 0x2913750, 0x2914169)
    call = caller[0x2913EE4]
    assert call.mnemonic == "call" and call.operands[0].imm == START
    for i in [call, *body.values()]:
        if i == call or 0x22B3175 <= i.address <= 0x22B31AB or 0x22B31F0 <= i.address <= 0x22B3214:
            print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")

    harness = q.Harness(image)
    last = MAX // 10000
    cases = [(p, a, b) for p in [0, 1, 2, last, last + 1, MAX]
             for a, b in [(0, 0), (8, 3), (0, 4), (9999, 10002), (MAX - 2, MAX),
                          (0, 2**60), (7, 7 + 2**61), (0, MAX)]]
    for p in [1, 2, last]:
        edge = MAX - 10000 * p
        cases.extend((p, edge - 1, edge + k) for k in (1, 2, 3))
    counts = collections.Counter()
    for case, got in zip(cases, rust(cases), strict=True):
        kind, events, expected = observed(harness, case)
        assert got == expected, (case, got, expected)
        counts[kind] += 1
        if case[0] == 1:
            print(case, kind, events, got)
    print("Rust agrees", len(cases), dict(counts))
    # Stop at the allocator stub for the largest admitted request.
    result = observed(harness, (0, 0, 2**60 - 1), fail=True)
    assert result[1] == [("ALLOC", 2**63 - 8), ("ALLOCERR", 8, 2**63 - 8)]
    print("allocator stub only", result)
    assert body[0x22B318A].bytes.hex() == "48c1e93d"
    early = q.Harness(image, patches={0x22B318D: 0x39})
    rejected = observed(early, (0, 0, 2**60 - 1), fail=True)
    assert rejected[1] == [("ALLOCERR", 0, 2**63 - 8)]
    print("shift bit flip at 0x22b318d lost allocator call", rejected)
    assert body[0x22B31F0].bytes.hex() == "b810270000"
    mutant = q.Harness(image, patches={0x22B31F1: 0x11})
    control = (1, 0, 4)
    changed = observed(mutant, control)[2]
    good = observed(harness, control)[2]
    assert changed != good
    print("stride bit flip at 0x22b31f1 rejected", changed, "!=", good)


if __name__ == "__main__":
    main()
