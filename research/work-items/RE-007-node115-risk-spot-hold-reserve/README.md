# RE-007: does the node #115 spot hold reservation `0x3bf4b00` rebuild from independent Rust?

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: none for the reconstructed function; public
  crates `indexmap 2.7.1` and `hashbrown 0.15.2` (MIT/Apache-2.0) are used as
  dependencies, the versions the vendor census already binds to node #115
- Claim status: observation (bytes, offsets, constants, call targets, GOT
  references, the bounds-check `Location`); inference (function, type, field and
  error names, and the source shape of the final check)
- Scope included: the complete FDE `0x3bf4b00..0x3bf4c25` (293 B)
- Scope excluded: its callees (`0x4717440`, `0x3ee69c0`, `0x3f16820` are
  registered elsewhere; `0x3ccabb0` and `0x3d08df0` are not), its 41 callers,
  the meaning of error tag `0xfa`, and every other `SpotClearinghouse` function

## Reproduce

Linux x86-64, repository root, the captured node is never run.

```
python3 research/work-items/RE-007-node115-risk-spot-hold-reserve/verify.py
python3 research/work-items/RE-007-node115-risk-spot-hold-reserve/verify.py --rebuild --report
python3 -m pytest -q tests/test_risk_spot_hold_reserve_115.py
```

The first command needs only Python. `--rebuild` needs
`rustc 1.95.0 (59807616e 2026-04-14)` through `rustup` and the crates pinned in
`src/node115-risk-spot-hold-reserve/Cargo.lock` (one `cargo fetch` from
crates.io; no Hyperliquid networking). It runs
`cargo +1.95.0 rustc --release --locked --bin recon -- --emit=obj -C relocation-model=pie`
with the release profile `opt-level=3`, `overflow-checks=true`,
`codegen-units=1`. `comparison.txt` is the saved output of the second command
and `target-disassembly.txt` is `objdump -d -M intel` of the target extent.

## Evidence (node #115, static)

Signature `(self, user: &[u8; 20], token: usize, wei: u64) -> bool`:

1. `token >= *(self + 0x38)` (length of a vector at `+0x28`): writes the u16
   tag `0xfa` to a stack value, passes it to `0x3d08df0` (drop glue: a jump
   table over u16 tags, 46 direct callers) and returns false.
2. `wei == 0` returns true before any lookup.
3. User lookup is the `indexmap` entry path on the map at `+0x370`: the hash
   call `0x4717440(k0 = +0x3a8, k1 = +0x3b0, user)` (SipHash keys of
   `RandomState`; registered window `node115-dep-action-dispatch-hash-address-4717440`),
   the 20-byte key copied to the stack, then `0x3ee69c0(&indices = +0x388, hash,
   &(key, entries_ptr = +0x378, entries_len = +0x380))` (registered as
   `hashbrown 0.15.2 RawTable::find`). A null bucket returns false; nothing is
   inserted for an unknown user.
4. The bucket index is bounds-checked against the entries length. The failure
   calls `core::panicking::panic_bounds_check` (GOT `0x64df620`, RELATIVE to the
   registered `0x1680cbf`) with `Location` `0x6476660`, which decodes to
   `.../z_vendor/indexmap/src/map/core/entry.rs:195:26`. In indexmap
   2.7.0 to 2.10.0 that is the `[` of `&mut self.entries[index].value` in
   `OccupiedEntry::get_mut`; in 2.11 and later it is a different line.
5. Buckets are 0x70 bytes with the value first. `0x3ccabb0(out, &value.balances,
   token)` (balance-map entry, 16 direct callers) and `0x3f16820(&out)` (registered
   as `Entry::or_default`) return the per-token `(total, hold, ..)` record.
6. `sum = hold + wei`; `fits = sum <= total` is computed, then `sum < hold`
   (overflow) forces false. When it fits, `hold = sum` is stored and true returned.

Callers: no direct `call`/`jmp`. The only reference to `0x3bf4b00` is GOT slot
`0x64e5af8`; 41 `call [rip+...]` sites use it, including the registered risk
window `0x3bfa340`.

Attribution to `risk`: the same user-state map (`+0x370`, read through
`0x4716cc0` by the registered windows `0x3bf4950`, `0x3bf4fa0`, `0x3bf4c30`) and
the same `(total, hold)` pair; the function lies inside the code range whose
panic locations name `l1/src/spot_clearinghouse/*`.

## Implementation and comparison

Rust: `src/node115-risk-spot-hold-reserve/main.rs`. `#![forbid(unsafe_code)]`.
`balance_entry`, `or_default` and `discard` are call-boundary placeholders,
not reconstructions; their bodies only fix the call shape.

| Window | Bytes | Raw-equal | Relocation-field bytes | Other differences |
|---|---:|---:|---:|---:|
| `0x3bf4b00` `spot_try_add_hold` | 293 | 270 | 28 (7 fields) | 0 |

`verify.py` resolves each masked field to its node #115 address, requires one
address per built symbol, rejects a flipped body byte, a window shifted by one
byte and an unmasked comparison, and decodes the target `Location` above.

Build-shape findings (inference, retained because they matter for later rebuilds):

- With `IndexMap::entry` as the only user of the `hash` and `find`
  instantiations, LLVM inlines both (single-call-site bonus) and the body
  grows. Node #115 `IndexMap::get` (`0x4716cc0`) also calls `0x4717440` and
  `0x3ee69c0`; adding one `get` user (`user_state`, as in #115) reproduces the
  out-of-line calls while `entry` itself stays inlined.
- The final check rebuilds only from a separate helper returning
  `hold.checked_add(wei).filter(|h| *h <= total)` matched as `Some(h)`. Inline
  `match`, `if let`, `is_some_and`, `map_or`, `map(..).unwrap_or(false)`,
  `overflowing_add` and `filter(..).map(..).is_some()` forms all produce
  different code (269 to 293 B, none relocation-qualified).

Negative results and unknowns:

- Whether the source used a helper with this exact name, or `filter` at all,
  is not established; only that this shape compiles to the observed bytes.
- Error tag `0xfa` meaning, the `0x3d08df0` drop glue, the balance-map entry
  `0x3ccabb0` and all callers remain unreconstructed.
