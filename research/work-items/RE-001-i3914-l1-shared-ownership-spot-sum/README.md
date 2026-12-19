# RE-001 #3914: tag-1 valuation helper 0x3bf4cb0 executed on the target bytes

- Component ID: l1-shared (agent-sweep owner selection, issue #3914). Follows
  `RE-001-i3914-l1-shared-ownership-dispatch-tags`, which left the tag-1 helper as an input.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: origin/main `7654decf3e` plus the dispatch-tags commit.
- Claim status: the helper's own instructions are interpreted with tools/x86_115.py, including its ring-buffer
  walk. The map lookup, the B-tree iterator step, the two pricing slots, the `Once`, the diagnostic and the panic
  are hooks that check the arguments the target passes. Business names are inferences and are marked as such.
  No gate change, no window registered.
- Scope included: the FDE `[0x3bf4cb0, 0x3bf4f9f)` (751 B, 198 instructions). Excluded: the pricing helpers
  `0x3bf61d0` and `0x434f790`, the lookup `0x4716cc0`, the B-tree step `0x37c4880`, the content of the default
  value at `0x64fd958`, and byte identity.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0, from the repository root:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum/verify.py   # compare with offline.log
(cd src/l1-shared && cargo +1.95.0 test --offline --locked --test spot_total_115)
bash research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum/rust_mutants.sh
(cd research/work-items/RE-001-i3914-l1-shared-ownership-spot-sum && sha256sum -c MANIFEST.sha256)
```

## Evidence

The helper is reached only through the RELATIVE slot `0x64e7b60`, from six `call [rip]` sites:
the dispatcher's tag 1 (`0x2c32dee` in `0x2c32960`), and `0x2c76e8a` (`0x2c767d0`), `0x5575b0e` (`0x5575680`),
`0x55763ee` (`0x5575f60`), `0x560e4b8` (`0x560dd90`) and `0x560f238` (`0x560eb10`). Its arguments are
`RDI = S` (dispatcher context `+0x80`), `RSI = &key`, `RDX = R` (context `+0x3ad8`, only passed on).

1. `0x4716cc0(S+0x370, &key)` returns the key's collection, or none. With none, the static default `0x64fd958`
   is used, guarded by the `Once` at `0x64fd9a8` (state 0 = done; otherwise `Once::call` via `0x64df9f0` with
   Location `once.rs:219:20`, then the lookup result is restored).
2. The collection has the same two layouts as the dispatcher's tag-4 collection. If the first word is
   `0x8000000000000000`, it uses the (root, height, length) form, walked by `0x37c4880`, which returns key and
   value pointers. Otherwise it is a ring of 32-byte elements (capacity, pointer, head, length; the head is wrapped
   by one capacity), walked inline in the target. Each element is `(token u64 at +0, amount u64 at +8)`.
3. Per element:
   - token 0 counts `amount / 100` (reciprocal `0x28f5c28f5c28f5c3` after `>> 2`);
   - for any other token it calls slot `0x64e78d0 -> 0x3bf61d0` (S, token, R). A zero result counts 0, with no
     row check;
   - otherwise it calls `0x64e71b8 -> 0x434f790` (amount, token, rate, 0, S+0x10) and uses RDX when AL bit 0 is
     set, else 0;
   - token 1 is used as is;
   - any other token needs `token < u64(S+0x38)`, else `Option::unwrap` on `None` (slot `0x64df830`, Location
     `l1/src/spot_meta.rs:119:33`). Its row (`u64(S+0x30) + token*0x158`) is exempt when `+0x40 == 4` and the
     u32 behind `+0x38` is `0x45505948` ("HYPE"). Every other row's value is capped at `10^16`.
4. The total saturates at `u64::MAX`, with one diagnostic per overflow (slot `0x64e4ea8`, EDI 0, Location
   `l1/src/qtys/mod.rs:833:1`). The total is returned; the dispatcher's tag 1 then requires it to be below 2^63.

These are the per-token rules the tag2-zero packet found for the single token of tag 2. Inference: tag 1 values
every token in the key's collection with that rule. Reading S+0x370 as the spot balances of the key is also an
inference.

Vectors: 903 (ring and B-tree layouts, lookup hit and default, Once done and pending, 200 wrapped rings, 25
saturation diagnostics, 322 row panics). The results agree with an independent Python model, and each pricing
call is checked to come in collection order. Executed: 192 of 198 instructions. Not executed: the null-element
exit `0x3bf4e07` (a ring element pointer is never null), two padding NOPs, and the no-carry arm
`0x3bf4f26`/`0x3bf4f29` after the diagnostic (the same operands are re-added, so it always carries).
Ten one-byte target mutants are each detected by 12 to 769 vectors (records.json).

## Implementation and comparison

`spot_total` in `src/l1-shared/src/sweep_valuation.rs` (MIT, written independently) takes the entries in
collection order, a pricing closure, the row count and an exemption predicate, and returns the sum and the
diagnostic count, or `SweepPanic::NoTokenRow`. `src/l1-shared/tests/spot_total_115.rs` replays all 903 rows of
`spot_total_vectors.tsv` (columns: rows, exempt tokens, `token:amount:rate:flag:value` entries, result,
diagnostics). It also checks that pricing is asked once per nonzero token, in order. `rust_mutants.sh`: 7 of 7
one-rule mutants fail that test. No byte comparison of a rebuilt helper was attempted.

## Results and limitations

- Tag 1 of the sweep dispatcher is now resolved down to the two pricing helpers it shares with tag 2.
- Still open: the pricing helpers `0x3bf61d0` and `0x434f790` (partly covered by spot-routes and spot-index
  packets, not re-checked here), the default value's contents, and the five other callers' use of the result.
- Next question: the tag-4 collector closure under `0x23659e0`, which is the last opaque input of the
  dispatcher apart from the per-clearinghouse amount `0x3beb980`, which the vaults-base-conversion-115 packet
  covers.
