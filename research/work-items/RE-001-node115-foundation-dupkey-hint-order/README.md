# RE-001 #3906 · Duplicate-key map readers over a byte sequence at 0x2b4f3c0, 0x2b528f0 and 0x470a6a0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.

Question: RE-001-node115-foundation-dupkey-visitors-p05 left these three open, with 1,093 bytes against 1,089 and 1,221
against 1,217 and only the size-hint instructions in another order. What gives the target's order?

## Observations

| FDE | Bytes | Raw equal | Pair |
|---|---:|---:|---|
| 0x2b4f3c0..0x2b4f881 | 1,217 | 1,102 | 20-byte key, 64-byte value |
| 0x2b528f0..0x2b52d31 | 1,089 | 969 | 20-byte key, 200-byte value |
| 0x470a6a0..0x470ab61 | 1,217 | 1,102 | same compiled body as 0x2b4f3c0 |

All bytes outside the recorded relocated fields are equal.

* The target limits the length first (`cmp`, `cmovb`) and then selects zero for an empty iterator (`test`, `cmove`).
* In the earlier harness the limit helper is `#[inline]` in the readers' own module. The two steps are then swapped,
  before the units are linked. Dropping `#[inline]`, or writing the helper as `hint.map_or(0, |n| n.min(..))`, did not
  change that.
* With the helper in a module of its own, `size_hint::cautious`, it is compiled in another unit and inlined only by
  ThinLTO. That gives the target's order and 0x2b528f0 is equal.
* 0x2b4f3c0 also needs its element reader to stay a call. With one 64-byte value in the crate it is inlined
  (901 bytes); with three values of the same layout it is a call. `crate_a` of the earlier harness already does this.

`hint.patch` holds both changes to that harness.

## Checks

`census.py` uses the selection and the controls of RE-005-node115-serialization-keyed-map-visitors: complete FDE extent,
each operand's destination, and the thread-local rewrite `gottpoff-ie-le` limited to std's `RandomState` keys at offset
-0x450. `--verify` repeats this from the saved bodies and rejects extents one byte short or long, a start one byte later,
and one flipped byte at the start, middle and end of the unmasked bytes.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools 0.33, binutils, patch. Static only; no captured or compiled program
is run. The build takes less than a minute.

```sh
p=research/work-items/RE-001-node115-foundation-dupkey-hint-order
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/build.sh work/hint
python3 -B $p/census.py --verify work/hint | cmp - $p/offline.log
python3 tools/run_tests.py --only tests/test_foundation_dupkey_hint_order_115.py
```

## Limits

* Keys and values are the layout stand-ins of the earlier harness. The code does not name the real types.
* That the node's source has the helper in a separate module is an inference from the instruction order. Another cause
  of late inlining would look the same.
* The readers near 0x4ed4000 have the opposite order (RE-005-node115-seqmap-cautious-readers).
* No gate changes.
