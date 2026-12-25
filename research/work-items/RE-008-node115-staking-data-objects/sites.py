"""sites.py OUT: write a probe with Location::caller() at given places with LazyLock statics of given value sizes and with
references to three given strings (a message prefix and two serde messages), and compile it.

The places and sizes are observations of node #115 (operands of the matched readers); the objects are what rustc 1.95.0 emits for them.
"""
from pathlib import Path
import os, subprocess, sys
PLACES = {"staking": [(185, 9), (239, 36), (243, 17), (325, 64)], "c_staking/jailing": [(38, 61), (199, 36)]}
STRINGS = ["VALIDATOR_JOIN", "struct variant StakingLink::StakingUser with 1 element", "struct variant StakingLink::TradingUser with 1 element"]
SIZES = [3, 4, 5]      # words of the value: LazyLock<T> holds max(value, initialiser pointer), then the state


def text(places):
    lines = {1: "use core::panic::Location as L; pub static SITES: [fn() -> &'static L<'static>; %d] = [" % len(places)}
    for line, column in places:
        lines[line] = " " * (column - 1 - 3) + "|| L::caller(),"
    lines[max(lines) + 1] = "];"
    return "\n".join(lines.get(i, "") for i in range(1, max(lines) + 1)) + "\n"


def main(out):
    src = Path(out) / "l1/src"
    (src / "c_staking").mkdir(parents=True)
    root = ["use std::sync::LazyLock;", "pub mod staking;", "pub mod c_staking { pub mod jailing; }"]
    for n in SIZES:
        root += [f"pub static LAZY{n}: LazyLock<[usize; {n}]> = LazyLock::new(|| std::hint::black_box([{n}; {n}]));"]
    root += [f"#[inline(never)] pub fn s{i}() -> &'static &'static str {{ &{chr(34)}{t}{chr(34)} }}" for i, t in enumerate(STRINGS)]
    (src / "lib.rs").write_text("\n".join(root) + "\n")
    for name, places in PLACES.items():
        (src / (name + ".rs")).write_text(text(places))
    subprocess.run([os.environ.get("RUSTC", "rustc"), "+1.95.0", "--edition=2021", "-Copt-level=3", "--crate-type=rlib", "--emit=obj", "--target",
                    "x86_64-unknown-linux-gnu", "-o", "sites.o", "l1/src/lib.rs"], cwd=out, check=True)


main(sys.argv[1])
