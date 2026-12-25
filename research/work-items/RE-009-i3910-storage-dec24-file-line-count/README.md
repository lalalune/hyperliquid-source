# RE-009 #3910: line count of a file, 0x1500e50 (1,083 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Window: `0x1500e50..0x150128b`, one complete `.eh_frame` FDE.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly; anyhow 1.0.86 and shlex 1.3.0 come from `src/*/vendor`. No Cargo.lock, no registry crate.

## Question

[RE-012-node115-startup-count-1500e50](../RE-012-node115-startup-count-1500e50/README.md) reached 1,093 B for this
function. Two differences were left: the order of the output tag store and the place of the quoting error block.
What source gives the 1,083 B of #115?

## Observations

- All bytes outside the 20 relocation fields are equal. Every call and GOT destination was read from #115.
- The unwind record is equal too: [RE-009-i3910-storage-dec24-file-line-count-unwind](../RE-009-i3910-storage-dec24-file-line-count-unwind/).
- The callee `0x1536720` (737 B) comes out of the same build equal outside relocations. It is registered elsewhere.

## Inferences from the build controls

- The body is one chained tail expression, from the word array to `parse`. Its temporaries live to the end of the
  function. A separate `let` for the output gives 1,109 B and an explicit `return` gives 1,104 B.
- The tag store order follows from `Shell::new` without `#[inline]`, as in
  [RE-009-i3910-storage-dec24-shell-files](../RE-009-i3910-storage-dec24-shell-files/README.md).
- The empty-output arm does not call `anyhow::format_err` directly. rustc gives a match arm that calls a `#[cold]`
  function branch weights (1:2000). They raise the frequency of the parser's multiply loop from below to above that
  of the quoting error block (0.077 against 0.059), so the two blocks change places and the body has 1,093 B. With a
  small function in between, inlined later, the weights are absent and the body matches.

## Not established

The name and form of that small function: `message` is a stand-in. All other names are inferred too. Eleven other
spellings of the field selection gave the same code, so `split_whitespace().next()` is one of several possible
sources. `build_mode`, `word`, `mv` and `main.rs` are stand-ins that keep functions out of line.

## Registry

This packet registers nothing. The range is held by the `extent-mismatch` row `node115-i3927-startup-count-1500e50` in
`research/byte-windows/fp-foundation.json`, which belongs to another worker. `proposed-window.json` is the row that can
replace it; adding it without removing the old one would create an overlap.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-file-line-count
    python3 -B $p/verify.py --self-test --rebuild        (about a minute)
    python3 -B $p-unwind/verify.py --self-test --rebuild (about a minute)
    python3 -m unittest tests/test_storage_i3910_dec24_file_line_count_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, requires identical output, and requires that four source
controls do not match. `offline.log` is one run. The body is unlinked: destinations are checked, not placed. No gate changes.
