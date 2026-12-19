# RE-001 #3914: sweep valuation dispatcher 0x2c32960, tags 0, 1 and 4 executed on the target bytes

- Component ID: l1-shared (agent-sweep owner selection; issue #3914 "Agent owner selection ... the callee `0x2c32960` is still opaque").
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `9ec5f3d02e`.
- Claim status: the dispatcher's own instructions are interpreted (tools/x86_115.py); the helpers it calls are
  hooks with checked arguments and fixture results. Observations: extents, table, slots, constants, Locations,
  executed results. Inferences are marked. No gate change, no window registered.
- Scope included: every non-unwinding instruction path of the FDE `[0x2c32960, 0x2c3323d)` (2,269 B, 466
  instructions) for tags 0..4. Excluded: the helper bodies (`0x3beb980`, `0x3bf4cb0`, `0x23659e0` and its
  closure, `0x4716be0`, the tag-2/3 helpers), byte identity of the dispatcher.

## Reproduce

Python 3.12.3, Capstone 5.0.7, numpy 2.3.5, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags/verify.py   # compare with offline.log
(cd src/l1-shared && cargo +1.95.0 test --offline --locked --test sweep_valuation_115)
bash research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags && sha256sum -c MANIFEST.sha256)
```

verify.py reads the ELF only. It rechecks the FDE, the five-entry signed table at `0x60a778`, 13
R_X86_64_RELATIVE slots, three f64 constants, the `HYPE` word, the three 43-byte unwrap messages and eight
Location records, then interprets the body over 1,557 vectors, compares every result with an independent Python
model, runs 12 mutation controls and checks that records.json and the vector file have not drifted (`--write`
regenerates them).

## Evidence

The only callers are five `call rel32` sites in the selection callback `0x24e5f90` (`0x24e602e`, `0x24e6047`,
`0x24e605c`, `0x24e6071`, `0x24e6086`; tags 0..4 in that order per the sweep-selection packet). No RELATIVE slot
names the dispatcher. Entry: RDI context, SIL tag, RDX 20-byte key. Table `0x60a778`: tag 0 `0x2c3298b`, 1
`0x2c32dc7`, 2 `0x2c32cb4`, 3 `0x2c32d7b`, 4 `0x2c32be0`.

**Shared scaling step (tags 0 and 4).** An integer `v` is converted with `cvtsi2sd`, multiplied by the f64 at
clearinghouse `+0x4e0`, then: a non-finite product (abs bits > `0x7fefffffffffffff`) becomes 0.0; a finite product
is clamped to `[-2^63, 2^63]` (`0x459808`, `0x459360`) and converted with saturation (`> 2^63-1024` at `0x458e50`
gives `i64::MAX`). `i64::MIN` goes to slot `0x64e00c0 -> 0x1681de0` with Location `library/core/src/num/mod.rs:418:5`
(panic). Otherwise the value is clamped to `±0x147ae147ae147ae` (`i64::MAX / 100`).

**Tag 0.** Clearinghouses are the array at context `+0x7c8`, count `+0x7d0`, stride `0x510`. For each in order:
look the key up with `0x4716be0` in clearinghouse `+0x60`; a miss uses the static default `0x64fda80` (a `Once`
at `0x64fdaf8`, state 0 = done, else `Once::call` via slot `0x64df9f0`, Location `once.rs:219:20`); call slot
`0x64e6d20 -> 0x3beb980` with `(out, value, 1, 1, r9 = clearinghouse+0x148, stack arg = clearinghouse)` and read the
signed qword at `out`; scale it; add it to a signed total. Overflow saturates per row and calls the diagnostic slot
`0x64e4ea8 -> 0x4524e40` with EDI 0 and Location `l1/src/qtys/mod.rs:834:1`. The total is returned without a sign
check. Zero clearinghouses return 0.

**Tag 1.** One call, slot `0x64e7b60 -> 0x3bf4cb0` with `(context+0x80, &key, context+0x3ad8)`. A negative result
reaches `Result::unwrap` on `Err` (message `0x5f21ca`, Location `l1/src/qtys/mod.rs:847:1`); otherwise it is returned.

**Tag 4.** Clearinghouse 0 is fetched twice; each time an error value `0x156` (u16) is built and dropped through
`0x44e0810`, and an empty registry is `Result::unwrap` with that error, Location
`l1/src/dex_registry/clearinghouses.rs:11:29` (the second check is unreachable once the first passed). The
collection at context `+0xa18..+0xa38` has two layouts: `+0xa18 == 0x8000000000000000` selects a
(root `+0xa20`, height `+0xa28`, length `+0xa30`) form, any other value a ring buffer (capacity `+0xa18`, pointer
`+0xa20`, head `+0xa28`, length `+0xa30`, element `0xd0` B, head wrapped by one capacity). Inference: a BTreeMap and
a VecDeque. The nine iterator words passed to `0x23659e0` are checked exactly for both layouts, plus the key and
the captures `(clearinghouse 0, context+0x80, context+0x670)`. The collector returns a Vec of u64. For each value:
above `0x28f5c28f5c28f5c` (`u64::MAX / 100`) it is added unscaled; otherwise it is scaled with clearinghouse 0's
rate and floored at 0. The unsigned sum saturates at `u64::MAX` with one diagnostic per overflow (Location
`l1/src/qtys/mod.rs:833:1`). The Vec is freed (slot `0x64df4a0`, size `8*cap`) when its capacity is nonzero. A total
`>= 2^63` reaches `Result::unwrap` (Location `qtys/mod.rs:847:1`); so every saturated sum ends in that panic.

**Tags 2 and 3** run against the models of `RE-001-i3914-l1-shared-ownership-tag2-zero` and `-tag3-net` with the
helper arguments those packets name; all 435 vectors agree, so both packets' dispatcher contracts hold on executed
bytes (tag 2's metadata check reads row `+0x40 == 4` and the u32 `0x45505948` "HYPE"; its row panic Location is
`l1/src/spot_meta.rs:119:33`).

Executed: 430 of the 443 instructions before the landing pads at `0x2c331e2`. The 13 not executed are two
padding NOPs (`0x2c32aa2`, `0x2c32b2e`), the no-carry arm `0x2c330a4` after the tag-4 diagnostic (the same
operands are re-added, so it always carries), two jumps after no-return panics, and the second
clearinghouse-0 panic block `0x2c331b4..0x2c331e0`.

## Implementation and comparison

`src/l1-shared/src/sweep_valuation.rs` (MIT, independent) implements the scaling step and tags 0, 1, 4 with helper
results as inputs and panics as values. `src/l1-shared/tests/sweep_valuation_115.rs` replays the 1,122 tag 0/1/4
rows of `sweep_valuation_vectors.tsv` (547 / 66 / 509; result printed as u64, diagnostic count for returned
values, panic kind otherwise) and checks five boundaries. `rust_mutants.sh` applies eight one-rule mutants to
the Rust module; all eight fail the vector test.

Target-side controls (records.json `mutation_controls`): 11 one-byte code patches and one dispatch-table swap
each change at least one vector result (1 to 933 of 1,557). Two candidate patches were dropped because they are
not observable in results: the tag-0 clamp *threshold* (`0x2c32a93`; clamping to the same limit gives the same
value) and the tag-4 saturation constant (`0x2c3309b`; any saturated sum panics anyway).

No byte comparison of a rebuilt dispatcher was attempted.

## Results and limitations

- Tags 0, 1 and 4 of `0x2c32960` are no longer opaque at the dispatcher level; with tag2-zero and tag3-net, all
  five tags now have an executed contract. No gate change requested.
- The helper results remain inputs: what `0x3beb980` (per-clearinghouse amount), `0x3bf4cb0` (tag 1) and the
  `0x23659e0` closure compute is not resolved here, so business names (account value, balances) are not claimed.
- The Once hook is called once per row in emulation because the hook does not change the state word.
- Next question: the per-element closure that `0x23659e0` runs for tag 4 over the `+0xa18` collection, and the
  output contract of `0x3beb980` for the `(1, 1)` arguments tag 0 passes.
