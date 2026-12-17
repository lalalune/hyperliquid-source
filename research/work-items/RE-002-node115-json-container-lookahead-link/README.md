# RE-002 · JSON map and sequence lookahead

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover twelve complete helper functions with the locked
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/) build.
Ten IDs come from [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/).
The two entries from [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
also occur in Wave 20 B. Verify all fourteen raw input slices and
their relocation records. Count each target interval once.

| has_next_key | has_next_element | External caller or chain roots |
| --- | --- | --- |
| 0x158f530 | 0x158f760 | 0x1596860 |
| 0x17053a0 | 0x1705620 | 0x1707920 |
| 0x1db91e0 | 0x1dbe830 | 0x1fb0d00 and 0x21e0cf0 |
| 0x1db9350 | 0x1dbe700 | 0x1e0fce0 |
| 0x3f479f0 | 0x3f4cb30 | 0x411ac80 |
| 0x525c660 | 0x525ca70 | 0x526d450 |

## External evidence

Exclude all twelve measured intervals before placement. The 19 witnesses
in the [comparison](linked-comparison.json) receive no byte credit.

* Each of five callers has direct calls to exactly one map and one
  sequence helper. Require a single 102-byte peek_error destination and
  check its calls and data layout. The six error functions share a
  position method, syntax slot and arithmetic panic. Validate the
  read.rs line 570 column 9 record followed by that panic reference in
  each caller. The rebuilt source location is line 597 column 9.
* The other pair inhabits the same reader neighborhood as 0x1db9350
  and 0x1dbe700. Two independent call paths select a different error
  function at 0x1d75490. Both outer methods call a key adapter and a
  243-byte value method. Each value method shares its deserializer with
  the corresponding 181- or 184-byte sequence adapter. Decode the calls
  into both measured helpers. Require both value methods to agree on
  the two error calls, location record and overflow slot.
* Fix the 36 addresses before checking [prior peer placements](../RE-002-i3929-vendor-peer-relocations/).
  Recreate the eight rejected trials and their exact difference lists,
  then the eight accepted partials. Each preserves the overflow field.
  Keep the original partial and rejected hashes, offsets, destinations
  and prior records.

## Results

The original compiler bodies agree on 3,804 bytes and the accepted
partials raise this to 3,836. With 12 PLT32, 12 PC32 and 12 GOTPCREL
fields placed, all **3,948 bytes** agree unmasked. All CIE and FDE
checks pass. None has an LSDA. A one-byte start shift fails for each
body. Flipping a bit at every source byte fails comparison or invalidates
an operand. Changing each address by eight produces 36 differences
in 36 tests. The 108 alternative bindings fail with 351 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached crates
for Wave 20 B.

```sh
set -e
p=research/work-items/RE-002-node115-json-container-lookahead-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two retained compiler object
directories. Neither probe nor node was executed. The public
serde_json 1.0.154 probe emits a longer peek_error. Only the calls
to it are placed here. The exact original crate revision, caller
types, data layout and whole-ELF equivalence remain open.
