# RE-015 #3921: the step of the token reply collector, 0x229b520, and the key size of its two sets

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Question.** `0x229b520..0x229b755` (565 bytes) had no registered window; RE-002-node115-sysroot-residual-census
lists it with the verdict `undetermined`. RE-015-i3921-functions-r3c-115 names it as the `next` of the token
rows that its registered collector `0x236e390` calls, and says its compiled body is equal but unclaimed. Is it equal under the repository's full
check, and do the functions it calls agree with the model?

**Result.** Yes for the body; the model of the row needed one correction first.

| Node function | End | Bytes | Raw equal | Fields | Role here |
|---|---|---:|---:|---:|---|
| 0x229b520 | 0x229b755 | 565 | 500 | 17 | **registered**: `Map<indexmap::map::Iter<u64, Token>, closure>::next` |
| 0x245c110 | 0x245c415 | 773 | 675 | 25 | compared: `clone_subtree` of a set of 8-byte keys |
| 0x24722c0 | 0x247259a | 730 | 706 | 6 | compared: drop of a set of 8-byte keys |
| 0x2310630 | 0x2310699 | 105 | 80 | 7 | compared: drop of one 0x70-byte reply |

All four are complete FDEs with equal length, equal bytes outside the relocation fields, equal unwind program and byte-identical exception table,
and every relocation field resolves to the one node address bound to its symbol in `cases.json`. The three "compared" functions already have
windows from other packets (`node115-coll-w12-245c110`, `node115-rsc-24722c0`, `node115-fde-twin-2310630`); this packet adds one window,
565 bytes, and changes no other.

## Observations

- 0x229b520 takes `(out, iter)`. `iter` is a slice cursor over 0x78-byte buckets (`[rsi]` current, `[rsi+8]` end). At the end it writes
  `0x8000000000000000` to `out[0]`. Otherwise it copies two strings (`+0x08/+0x10` and `+0x20/+0x28`, allocation of exactly the length, `memcpy`),
  clones two maps (`+0x38..+0x50` and `+0x50..+0x68`; an empty map is written as root 0 and length 0, a map with length but no root takes
  `Option::unwrap_failed` with a location in `alloc/src/collections/btree/map.rs`), and copies the words at `+0x30` and `+0x70`.
- Both map clones call 0x245c110 (at 0x229b5e0 and 0x229b647). The cleanup path calls 0x24722c0.
- Output: string at `+0x00`, string at `+0x18`, the word from `+0x70` at `+0x30`, the word from `+0x30` at `+0x38`, the maps at `+0x40` and `+0x58`.
- Its only callers are two sites in the registered collector 0x236e390 (0x236e3bb, 0x236e5c3).

## What was corrected

The harness of RE-015-i3921-functions-r3c-115 gives the two sets 20-byte keys. With that harness, unchanged, 0x229b520 is equal as well, because
the step never touches a key. The functions it calls are not: `clone_subtree` builds to 968 bytes against 773 at 0x245c110, and the set drop to
845 against 730 at 0x24722c0.

`harness/` is a copy of that packet's `harness_tokens` with one change in `src/tokens.rs`: the sets are `BTreeSet<u64>`. The feature `key20`
restores the 20-byte key; `control.py` builds it (4 units) and gets the same three numbers: step equal, 968 and 845 (`key20-control.json`). Then `clone_subtree`, the
set drop and the reply drop are equal to the node's bodies at the addresses the step calls. So the two sets of a token row hold 8-byte keys
without drop code, not addresses.

Supporting label already on main: `node115-rsc-24722c0` describes 0x24722c0 as a map drop with a layout-equivalent 8-byte representative.

## Build

`cases.json`: rustc 1.95.0, release, ThinLTO, features `tokens,votes`, 6 codegen units for the harness crate. The unit count is a device of the
build, not a claim about the node's crates. Measured (differing bytes outside relocation fields, same-size body):

| Units (features `tokens,votes`) | step | clone_subtree | set drop | reply drop |
|---|---:|---:|---:|---:|
| 2, 6 | 0 | 0 | 0 | 0 |
| 3, 4, 5, 7, 8, 9, 10, 12, 16, 24, 32 | 0 | 0 | 14 | 0 |
| 1 | 0 | no same-size body | 18 | 0 |

## Limits

- `u64` is a stand-in for any 8-byte key without drop code whose clone is a copy; the key's meaning is not shown. Field and type names are guesses.
- The collector 0x236e390 is **not** reproduced by this variant: in all 26 builds tried (the 14 unit counts above, and units 2, 4 and 6 with the
  feature sets `tokens`, `tokens,referrers`, `tokens,interest` and all four) rustc places it in the unit of its caller and inlines it. Its
  registered match comes from the 20-byte variant, where it lands in another unit. Its body calls the step, the reply drop and the vector drop
  and holds no key code, so the two results do not conflict, but one source that gives all five functions in one build is not shown.
- `_rjem_malloc`, `_rjem_sdallocx`, `_Unwind_Resume` and `memcpy` are not compiled as Rust by the harness; they are bound by address or import name.
- The drop of the reply vector (0x2314b30, 86 bytes in the node, 284 built) is not equal, as in the earlier packet.

## Reproduce

```
python3 research/work-items/RE-015-i3921-token-rows-next-229b520-115/verify.py --rebuild --controls
python3 research/work-items/RE-015-i3921-token-rows-next-229b520-115/control.py
python3 -m unittest tests.test_i3921_token_rows_next_229b520_115
```

`offline.log` is the output of the first two commands on main e558ef9e57. The unit test replays the records and reads the recorded control; it does not run cargo. `--controls` corrupts the records and bodies in 36 ways; 28 apply and are
all rejected.

## Next step

Carry the 8-byte key into `harness_tokens` of RE-015-i3921-functions-r3c-115 together with a caller that keeps the collector out of line, so that
0x236e390 and its four callees come from one source.
