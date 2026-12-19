# RE-002 (11389): quantity formatter writing Wei(value)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are unrebased ELF VAs.
Part of issue 11389. Status: partial; no gate changes.

## Result

One complete #115 FDE, 0x434eaa0 (142 B, 119 B raw-equal), is equal outside relocation fields to the rustc 1.95.0
body of the stand-in `Debug::fmt` in `harness/src/main.rs`. Each relocation is resolved and checked
(`census.json`). Component `assets`, the component of the other quantity windows (for example the `WeiPriv`
visitors at 0x25eba20 and 0x4228e40). No dependency tag.

## Observations

- The body builds two format arguments: a str (pointer and length 3, the string `Wei`, read by `census.py --names`)
  stored on the stack, and a copy of the `u64` at offset 0 of `self`. It calls `core::fmt::write` through the GOT
  with a template of two arguments and one literal `(` between them. If that succeeds, it writes `)` with the
  `write_str` of the output.
- The name is therefore not a string literal in the format string (rustc 1.95 would fold a literal into the
  template), and the value is a temporary, not a place.
- The function has no direct caller. GOT slot 0x64e78e8 holds its address, and six instructions load that slot
  (`offline.log`). One of them is in the registered spot pro-rata allocation window 0x3d5e540 (component `risk`).

## Method

`harness/` is one binary crate without dependencies. `Wei::fmt` writes `write!(f, "{}({}", Self::name(),
self.raw())?` and then `f.write_str(")")`, where `name()` returns `"Wei"` and `raw()` returns the `u64`.
`census.py` reuses the pair-store census (`RE-002-i3929-pair-store-json-seq`): it compares the rebuilt body with
every uncompared #115 FDE of the same length outside relocation fields, then resolves and checks each relocation.
Only 0x434eaa0 matched. Each window label carries the name that its #115 copy loads, so a copy with another
name would get its own label.

## Not established

- The source text, the macro (if any) and the Rust type name. The stand-in source shows that these choices give the
  same compiled form, not that the node uses the same text.

## Reproduce

    python3 research/work-items/RE-002-i11389-qty-debug-fmt/census.py --verify
    python3 research/work-items/RE-002-i11389-qty-debug-fmt/census.py --names
    CARGO_TARGET_DIR=$TMPDIR/qf python3 research/work-items/RE-002-i11389-qty-debug-fmt/census.py --verify --rebuild
    python3 tools/run_tests.py --only test_i11389_qty_debug_fmt_115.py
