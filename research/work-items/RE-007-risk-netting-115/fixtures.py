"""Exercise the same connected source in the inherited and new offline Rust fixtures."""
from collections import Counter
import subprocess

from create import HERE, PRIOR, once
from cases import ref
from compare import elf, need


def fixtures(src, rust, deps):
    # Keep the same Rust source for each driver, suppressing only the external
    # allocator. The standard test allocator handles the model's private state.
    def build(name, driver):
        program = src.parent / (name + ".rs")
        program.write_text(src.read_text() + "\n" + driver)
        exe = src.parent / name
        subprocess.run(rust + [program] + deps + ["--cfg", "replay", "-o", exe], check=True)
        return exe

    tables = (PRIOR / "resolved_fixture.rs").read_text()
    tables = once(tables, "row.divisor().get()", "row.divisor()")
    print(subprocess.check_output([build("tables", tables)], text=True).strip())

    vectors = (PRIOR / "connected_fixture.rs").read_text()
    # Resolve to the empty built-in table to reproduce the earlier dummy
    # tier's fallback leverage of three in the retry-order test.
    vectors = once(vectors, "margin_table_id: 12,", "margin_table_id: 0,")
    vectors = once(vectors, "let d: NonZeroU32 = read!();", "let d: u32 = read!();")
    vectors = once(vectors, "    notify_order();", "    boundaries();\n    notify_order();")
    driver = build("vectors", vectors + "\n" + (HERE / "boundaries.rs").read_text())
    inputs = [*ref.named_cases(), *ref.grid_cases(), *ref.vector_cases(9000)]
    cases = [c for c in inputs if c.args[0] in (0, 1) and c.args[1] != 0]
    data = []
    for c in cases:
        args = list(c.args)
        args[8] &= 0xffffffff  # Position.table is 32 bits. Exclude the padding.
        data.append(" ".join(map(str, args)) + "\n")
    stream = "".join(data)
    result = subprocess.check_output([driver], text=True, input=stream)
    outcomes = Counter()
    for c, line in zip(cases, result.splitlines(), strict=True):
        status, balance, row, *_ = ref.spec_run(c)
        if status != "ok":
            balance, row = c.args[11], c.args[:9]
        expected = [balance, int(row[3] != 0), row[1], row[2] if row[0] == 1 else 0,
                    *row[3:8], row[8] & 0xffffffff]
        label, *values = line.split()
        need(label == status and list(map(int, values)) == expected, c.name)
        outcomes[label] += 1
    print("layout, bad metadata, wrapped deque, occupied reject, close and post-commit panic passed")
    print("fresh and retry at 0, 63, 64, 65 passed, notification totals MAX-11 and MAX-6")
    print("occupied writebacks", len(cases), dict(outcomes), "excluded", len(inputs) - len(cases))
    print("stream sha256", elf.sha(stream.encode()), elf.sha(result.encode()))
