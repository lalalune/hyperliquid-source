# RE-007 · node #115 dex-registry: per-asset perp-dex tracker call with oracle entry and fill collection (0x5aed910)

- Component / issue: `dex-registry` (#3920). The owner table (RE-001-node115-function-owners) gives `component:dex-registry` (inlined-location); the two unwrap Locations name `l1/src/dex_registry/clearinghouses.rs` and `l1/src/dex_registry/perp_dex.rs`.
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (static comparison only; the node is never run)
- Toolchain: rustc 1.95.0, cargo release, opt-level 3, overflow checks on, codegen-units 16, ThinLTO, `CARGO_INCREMENTAL=0`; no crates.io dependencies

## Result

One previously uncompared `.eh_frame` FDE matches outside its relocation fields (`verify.py` output in `offline.log`):

| FDE | Bytes | Raw equal / relocation B | Window id |
|---|---:|---:|---|
| `0x5aed910..0x5aedc44` | 820 | 729 / 108 | `node115-fp-dexreg-tracker-apply-5aed910` |

For every byte outside a relocation field, `verify.py` flips it and checks that the comparison then fails (712 single-byte changes rejected).
The 27 relocation fields are filled by the linker. Their #115 values are decoded from the target and listed in `records.json` (`operands`); they are not compiled.

## What the function does (observations)

Signature shape: `(out: *mut Result<(), L1Error>, user: &[u8; 20], arg: Arg (0x58 B, by pointer), st: &mut State)`.

1. `dex = arg.asset / 10000` (`arg + 0x38`, multiply by `0x346dc5d63886594b`, shift 11).
2. `st.clearinghouses.get(dex).ok_or(L1Error 0x156).unwrap()` (Vec at `+0x1330`, stride `0x510`). On success the eager error is dropped through drop copy `0x44e0810`; on failure `unwrap_failed` gets the `clearinghouses.rs` Location.
3. `st.perp_dexes.get(dex)...unwrap()` (Vec at `+0x4630`, stride `0x200`), result unused; drop copy `0x42320d0`, `perp_dex.rs` Location.
4. `ch.oracle.entries[asset % 10000]` (Vec at clearinghouse `+0x148`, stride `0x60`, `oracle.rs` bounds-check Location). The 8-byte field at `+0x20` is kept. Rustc places it before the references in the closure, so it carries a niche (a pointer in the probe).
5. The perp-dex lookup again (mutable), `fills = Vec::new()` (element `0x2b8` B, drop `0x5b0d0d0`), the clearinghouse lookup again.
6. `pd.tracker` (`+0x188`) `.apply(closure)` (`0x5a1e320`) with a 0x98-byte moved closure `{ arg, entry, ch, st, &mut fills, st[+0x4540], user }`, returning a 0x70-byte `Result<(), L1Error>` (Ok niche `0x1a2`).
7. `finish(fills, dex, st)` (`0x593b2f0`), then the result is returned.

The lookup error drops and both callees are told apart by relocation target: the probe drop copy from the `clearinghouses` unit maps to `0x44e0810`, the one from `perp_dex` to `0x42320d0`, and the unit-local copy to `0x5b1b250`.

## Source shape that decides the bytes (inferences backed by controls)

- The 4th lookup, the closure and `apply` sit in an inlined helper that takes `arg` as its own parameter: on unwind `arg` (`0x5b0cee0`) is dropped before `fills`.
- The closure is `move`, mentions `user` first, and is built inside the call argument after the receiver `&mut pd.tracker` is formed.
- The value at `+0x4540` is read after the 4th lookup error drop. A plain `u64` field lets LLVM hoist the load above that call (`--cfg fee_plain`: 824 B, not qualified). The probe reads it through `Cell<u64>`. The real field type is unknown.
- The fills element drop may unwind (here a `Box<dyn Any>` field). With an element whose drop cannot unwind (`--cfg fill_plain`) the length is equal but one terminate block is laid out elsewhere (50 B differ, not qualified).
- A second `L1Error` drop user in the same module keeps the local `L1Error` drop of that unit out of line, so the drop of `Result<(), L1Error>` inlines as `cmp 0x1a2; call 0x5b1b250`. Without it (`--cfg no_company`) the result drop stays out of line (808 B, not qualified). This is a build device, not a claim about the node.
- The stand-in `L1Error` has 70 variants with mixed heap payloads so its drop glue is large; the real enum is larger (tags up to `0x1a1`).

## Limits and unknowns

- All type and field names are stand-ins. `Arg`, the tracker, the oracle entry, the fill element and the `+0x4540` value are not identified. The `apply`, `work` and `finish` bodies are stand-ins and are not credited.
- The callees `0x5a1e320` and `0x593b2f0` remain uncompared.
