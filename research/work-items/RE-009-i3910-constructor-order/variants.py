#!/usr/bin/env python3
"""Create Rust source variants. No target binary or target-derived order inputs."""
from pathlib import Path
import sys

assert __debug__
HERE = Path(__file__).resolve().parent
CASES = (
    "typed", "typed-reverse", "typed-v0", "typed-v0-reverse",
    "erased", "erased-reverse", "erased-v0", "erased-v0-reverse",
    "erased-separate", "erased-v0-separate",
    "typed-rpc", "typed-evm", "typed-metadata", "typed-name",
    "typed-direct", "typed-first",
)
LABELS = ("TXS", "NUMBERS", "BLOCKS", "ACCOUNTS", "CONTRACTS", "STORAGE")


def generate(case):
    assert case in CASES
    tags = case.split("-")
    rust = (HERE / "typed.rs").read_text()
    if "erased" in tags:
        rust = (rust.replace("Rows<L, V>", "Rows<L>").replace("Empty(PhantomData<V>)", "Empty")
                .replace("Tree<K, L, V>", "Tree<K, L>").replace("Rows<(), Place>", "Rows<()>")
                .replace("Rows<u64, Block>", "Rows<u64>"))
    if "name" in tags:
        rust = rust.replace("Place", "EvmTxLookup")
    if "direct" in tags or "first" in tags:
        a = rust.index("    let pending = ")
        b = rust.index(";\n    Route {", a)
        value = rust[a+len("    let pending = "):b].replace("\n", "\n    ")
        rust = (rust[:a] + "    Route {\n        pending: " + value + "," +
                rust[b+len(";\n    Route {"):].replace("\n        pending,", ""))
    if "first" in tags:
        field = "    pending: Option<Tree<K, L, V>>,\n"
        assert rust.count(field) == 1
        rust = rust.replace(field, "").replace("struct Route<K, L, V> {\n", "struct Route<K, L, V> {\n"+field)
    lines = rust.splitlines(keepends=True)
    roots = [n for n, line in enumerate(lines) if any(line.startswith("static "+k+":") for k in LABELS)]
    uses = [n for n, line in enumerate(lines) if any(line.strip() == "black_box(&"+k+");" for k in LABELS)]
    assert len(roots) == len(uses) == 6
    if "reverse" in tags:
        for rows in (roots, uses):
            inverse = [lines[i] for i in reversed(rows)]
            for n, new in zip(rows, inverse):
                lines[n] = new
    if "rpc" in tags or "evm" in tags:
        skip = slice(3, 6) if "rpc" in tags else slice(0, 3)
        for n in roots[skip] + uses[skip]:
            lines[n] = ""
        if "evm" in tags:
            lines = [x for x in lines if not x.startswith("static GROUP:") and "black_box(&GROUP)" not in x]
    return "".join(lines)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(*CASES)
    else:
        name, output = sys.argv[1:]
        Path(output).write_text(generate(name))
