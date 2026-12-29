#!/usr/bin/env python3
"""Compare the archival Rust writer with Python big integers and format controls."""

import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tools import evm_wei_user_record_115 as prior

SOURCE = ROOT / "src/evm/src/archive.rs"
DRIVER = """
use std::io::{self, BufRead};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let line = line?;
        let values = line.split_whitespace().map(|word| word.parse::<u64>())
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = String::new();
        archive::write_wei_json(&mut out, values.try_into().unwrap())?;
        println!("{out}");
    }
    Ok(())
}
"""
FORMAT = bytes.fromhex("c12000806000")


def compile_source(source, output, *args):
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "-O", *args,
                    str(source), "-o", str(output)], check=True)


def cases():
    rng = random.Random(290115)
    yield 0
    yield (1 << 256) - 1
    for bit in range(1, 256):
        yield (1 << bit) - 1
        yield 1 << bit
        yield (1 << bit) + 1
    for width in (64, 128, 192, 256):
        for _ in range(512):
            yield (1 << (width - 1)) | rng.getrandbits(width - 1)


def compare_flags(directory):
    probe = directory / "probe.rs"
    obj = directory / "probe.o"
    for spec in ("{value:#x}", "{value:x}", "{value}", "{value:#08x}", "{value:#X}"):
        probe.write_text(
            "use std::fmt;\n"
            "pub fn render(out: &mut dyn fmt::Write, value: u64) -> fmt::Result {\n"
            f"    fmt::write(out, format_args!({json.dumps(spec)}))\n"
            "}\n"
        , encoding="utf-8")
        compile_source(probe, obj, "--crate-name", "format_probe", "--crate-type", "lib", "--emit=obj")
        # UpperHex and LowerHex use the same alternate flag bytecode, so the
        # target's verified nibble table distinguishes the case independently.
        assert (FORMAT in obj.read_bytes()) == (spec in ("{value:#x}", "{value:#X}")), spec
    print("alternate hex template matched; plain hex, decimal and padded controls differ")


def compare_archive_example(actual):
    value = 1 << 128
    stream = prior.Stream("archive-wei-quoted-hex")
    case = prior.body_case(stream, 0x22EAB20, 1)
    start = case["base"]
    case["st"][start:start + 32] = value.to_bytes(32, "little")
    case.update(cap=4096, cur=0, indent=b"  ", plan=[], okplan=[])
    prior.fill_plan(stream, case)
    case["fault"] = -1
    calls, before, _, _, _ = prior.model(case)
    assert any(call[0] == "u256_json" for call in calls)
    before_value = before.splitlines()[1]
    assert before_value == b'  "wei": ,'
    print(f"before (recording stub): {before_value.decode().strip()}")
    print(f"after (compiled Rust): \"wei\": {actual},")


def main():
    vector = list(cases())
    rows = []
    for integer in vector:
        words = [(integer >> shift) & ((1 << 64) - 1) for shift in (0, 64, 128, 192)]
        rows.append(" ".join(map(str, words)))
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        driver = directory / "driver.rs"
        driver.write_text(f"#[path = {json.dumps(str(SOURCE))}] mod archive;\n{DRIVER}", encoding="utf-8")
        program = directory / "archive_wei"
        compile_source(driver, program)
        result = subprocess.run([program], input="\n".join(rows) + "\n",
                                capture_output=True, text=True, check=True)
        actual = result.stdout.splitlines()
        assert len(actual) == len(vector)
        for text, integer in zip(actual, vector, strict=True):
            assert text == json.dumps(hex(integer)), (text, integer)
        print(f"{len(actual)}/{len(vector)} quoted hex values matched Python big integers")
        compare_archive_example(actual[vector.index(1 << 128)])
        compare_flags(directory)


if __name__ == "__main__":
    main()
