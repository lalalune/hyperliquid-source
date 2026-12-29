#!/usr/bin/env python3
"""Compare overflow-number results to the repository's independent Rust decoder."""

import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import tomllib

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT))
from tools.re19_json_long_significand_115 import FloatResult, finish_long_fraction, finish_long_whole
from tools.re19_json_number_tail_115 import BINARY, SHA256, Image, read_environment


def digit_bytes(rng, count):
    return bytes(rng.randrange(48, 58) for _ in range(count))


def cases():
    rng = random.Random(190115)
    for _ in range(1024):
        sign = rng.choice([b"", b"-"])
        whole = rng.choice([b"4", b"9"]) + digit_bytes(rng, rng.randrange(20, 88))
        yield sign + whole + b","
        yield sign + b"18446744073709551616." + digit_bytes(rng, rng.randrange(1, 34)) + b"]"
        yield sign + b"1234." + digit_bytes(rng, 48) + b"]"
        yield sign + b"0." + b"0" * rng.randrange(313, 355) + b"9" + digit_bytes(rng, 39) + b","


def first_overflow(digits):
    for end in range(1, len(digits) + 1):
        if int(digits[:end]) >= 1 << 64:
            return end - 1
    raise AssertionError("expected a test case that exceeds u64")


def model(text, env):
    start = int(text.startswith(b"-"))
    number = text[start:-1]
    whole, dot, fraction = number.partition(b".")
    end = first_overflow(whole + fraction)
    prefix = int((whole + fraction)[:end])
    if end < len(whole):
        return finish_long_whole(text, start + end, prefix, start == 0, env)
    assert dot
    prior_fractional_digits = end - len(whole)
    cursor = start + end + 1
    return finish_long_fraction(text, cursor, prefix, -prior_fractional_digits, start == 0, env)


def manifest():
    vendor = ROOT / "src/node-runtime/vendor"
    deps = ("serde_json", "itoa", "memchr", "serde", "serde_core", "serde_derive",
            "proc-macro2", "quote", "syn", "unicode-ident", "zmij")
    # Reuse the exact dependency paths pinned by the repository's runtime crate.
    runtime = tomllib.loads((vendor.parent / "Cargo.toml").read_text(encoding="utf-8"))
    patched = runtime["patch"]["crates-io"]
    patches = "\n".join(
        f'{name} = {{ path = {json.dumps(str(vendor.parent / patched[name]["path"]))} }}'
        for name in deps
    )
    return (
        '[package]\nname = "long-significand-reference"\nversion = "0.1.0"\nedition = "2024"\n'
        f'[[bin]]\nname = "reference"\npath = {json.dumps(str(PACKET / "reference.rs"))}\n'
        '[dependencies]\nserde_json = "=1.0.154"\n'
        "[patch.crates-io]\n" + patches + "\n"
    )


def main():
    inputs = list(cases())
    blob = BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise ValueError("target SHA-256")
    env = read_environment(Image(blob))
    with tempfile.TemporaryDirectory() as directory:
        cargo_manifest = Path(directory) / "Cargo.toml"
        cargo_manifest.write_text(manifest(), encoding="utf-8")
        command = ["cargo", "+1.95.0", "run", "--quiet", "--offline", "--manifest-path", str(cargo_manifest)]
        output = subprocess.run(command, input=b"\n".join(inputs) + b"\n",
                                stdout=subprocess.PIPE, check=True)
    rows = output.stdout.splitlines()
    assert len(rows) == len(inputs)
    for text, row in zip(inputs, rows, strict=True):
        bits, cursor = row.split()
        expected = FloatResult(int(bits, 16), int(cursor))
        actual = model(text, env)
        assert actual == expected, (text, expected, actual)
    print(f"{len(inputs)}/{len(inputs)} results matched serde_json 1.0.154 binary64 bits and cursors")


if __name__ == "__main__":
    main()
