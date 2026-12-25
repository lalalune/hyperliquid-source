#!/usr/bin/env python3
"""RE-011 #3922. The text a transaction index may have, from node #115's alloy `Index` decoder 0x26e6440.

The string arm is interpreted offline from the ELF bytes. The binary is never executed.
"""
import argparse
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

DECODER = (0x26e6440, 0x26e6b72)
ENTRY = 0x26e65f3        # the string is parsed: pointer in rcx, length at [rsp+0x20]
OK = 0x26e6a25           # the value is in rcx
ERRORS = (0x26e6a32, 0x26e6a61)  # calls that build the decimal and the hex parse error
# Direct calls from the two outer polls down to the decoder.
CALLS = [
    (0x2d0808b, 0x2d10750, "eth_getTransactionByBlockNumberAndIndex poll 0x2d07e10, positional"),
    (0x2d07fa5, 0x1d73c80, "eth_getTransactionByBlockNumberAndIndex poll 0x2d07e10, named"),
    (0x2d0ae17, 0x2d10750, "eth_getTransactionByBlockHashAndIndex poll 0x2d0ab90, positional"),
    (0x2d0ad1c, 0x1d74c50, "eth_getTransactionByBlockHashAndIndex poll 0x2d0ab90, named"),
    (0x2d10818, 0x1d6c160, "positional value"),
    (0x1d73cc9, 0x1ebbd40, "named object, by number"),
    (0x1d74c99, 0x1f1ee60, "named object, by hash"),
    (0x1d6c1e7, 0x26e6440, "decoder"),
    (0x1ebc1d9, 0x26e6440, "decoder"),
    (0x1f1f44b, 0x26e6440, "decoder"),
]
MUTATIONS = [
    (0x26e6601, 0x30, 0x31, "prefix compare 0x7830 -> 0x7831"),
    (0x26e6602, 0x78, 0x58, "prefix compare `0x` -> `0X`"),
    (0x26e6676, 0x2b, 0x2d, "decimal sign `+` -> `-`"),
    (0x26e6981, 0x2b, 0x2d, "hex sign `+` -> `-`"),
    (0x26e66a9, 0x09, 0x08, "largest decimal digit 9 -> 8"),
    (0x26e69bf, 0x0f, 0x0e, "largest hex digit 15 -> 14"),
]


def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)


def texts():
    alphabet = "019aFgxX+- "
    for size in range(4):
        for letters in itertools.product(alphabet, repeat=size):
            yield "".join(letters)
    for digits in itertools.product("0f+-X", repeat=2):
        yield "0x" + "".join(digits)
    top = 2**64
    for value in (0, 1, 10, 255, top // 16, top - 1, top, top + 1, top * 16 - 1):
        for sign in ("", "+", "-"):
            for zeros in (0, 1, 4, 20):
                yield f"{sign}{'0' * zeros}{value}"
                yield f"0x{sign}{'0' * zeros}{value:x}"
                yield f"0x{sign}{'0' * zeros}{value:X}"
                yield f"0X{sign}{'0' * zeros}{value:x}"
    yield from ("0x" + "0" * 17 + "g", "0" * 20 + "a", "9" * 40 + "x", "0x" + "f" * 40 + "z", "\u0661", "0x\u0661", "1\n")


def parse(machine, text):
    """The value #115 reads from `text`, or None where it builds a parse error."""
    raw = text.encode()
    memory = machine.memory
    machine.regs = [x.POISON] * 16
    memory.put_bytes(x.HEAP_BASE, raw + b"\xa5" * 8)
    machine.regs[x.RSP] = x.STACK_TOP - 0x1000
    memory.write(machine.regs[x.RSP] + 0x20, 8, len(raw))
    machine.regs[x.RCX] = x.HEAP_BASE
    pc = ENTRY
    for _ in range(4000):
        if pc == OK:
            return machine.regs[x.RCX]
        if pc in ERRORS:
            return None
        require(DECODER[0] <= pc < DECODER[1], f"left the decoder at {pc:#x} for {text!r}")
        pc = machine.step(x.decode(machine.read_code, pc))
    raise SystemExit(f"FAIL: step limit for {text!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--rust", action="store_true", help="also run the evm-rpc replay")
    args = parser.parse_args()
    image = x.load_image()
    print("node #115", x.SHA256)
    require(tuple(image.exact_fde(DECODER[0])) == DECODER, "decoder FDE")
    for at, target, note in CALLS:
        row = x.decode(lambda va, count: image.blob[image.offset(va):image.offset(va) + count], at)
        require(row.op == "call" and row.target == target, f"call at {at:#x}")
        print(f"call {at:#x} -> {target:#x}  {note}")
    cases = list(dict.fromkeys(texts()))
    machine = x.Machine(image)
    found = {text: parse(machine, text) for text in cases}
    body = "".join(f"{t.encode().hex()}\t{'error' if v is None else v}\n" for t, v in found.items())
    if args.save:
        (HERE / "vectors.tsv").write_text(body, newline="\n")
    require((HERE / "vectors.tsv").read_text() == body, "saved vectors")
    accepted = sum(v is not None for v in found.values())
    print(f"{len(cases)} texts: {accepted} accepted, {len(cases) - accepted} refused, sha256 {hashlib.sha256(body.encode()).hexdigest()}")
    for text in ("0x0", "0x0000", "0X0", "5", "+5", "0x+0", "-0", "", "0x", "0x" + "0" * 20 + "1", str(2**64)):
        value = parse(machine, text)
        print(f"  {text!r}: {'refused' if value is None else value}")
    for at, old, new, note in MUTATIONS:
        require(image.blob[image.offset(at)] == old, f"mutation source {at:#x}")
        patched = x.Machine(image, {at: new})
        changed = sum(parse(patched, t) != found[t] for t in cases)
        require(changed > 0, f"mutation {at:#x} not detected")
        print(f"mutation {at:#x} {note}: {changed} texts change")
    if args.rust:
        run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j", "3", "--manifest-path",
                              "src/evm-rpc/Cargo.toml", "--test", "tx_index_text_115"], cwd=ROOT, capture_output=True, text=True)
        require(run.returncode == 0, run.stdout[-3000:] + run.stderr[-3000:])
        for line in sorted(v for v in run.stdout.splitlines() if v.startswith("test ")):
            print(line.split("; finished")[0])
    print("ok")


if __name__ == "__main__":
    main()
