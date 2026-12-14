# RE-002 · Integer skipping and collection termination

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Resolve six 586-byte `ignore_integer`, six 179-byte `end_map` and six
256-byte `end_seq` functions. Retain all 16
[Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
and two [Wave 20 A](../RE-005-node115-wave20-serde-json-a-census/)
IDs and check every previous unlinked slice and relocation geometry.
The [reader probe](../RE-002-node115-json-map-reader-link/) uses Rust
1.95.0 and a locked serde_json 1.0.152 build. Both earlier probes used
1.0.154. The emitted code agrees across those versions. The reader
increment Location specifies line 570 column 9 in #115 and 1.0.152.
Version 1.0.154 gives line 597. Revision identity remains open.

## External evidence

Exclude all 18 [intervals](windows.json) throughout placement.
Check complete compiler bytes and call roles at 20 external functions
and retain their operands in the [comparison](linked-comparison.json).

* Each integer entry has a parser group with parse_exponent immediately
  following, parse_number in the preceding 2 KiB and peek_invalid_type
  within the following 4 KiB. The parse_number function calls the same
  exponent parser twice. The three methods agree on the error target,
  while parse_number and peek_invalid_type agree on peek_error.
  The two destinations have 71- and 102-byte FDEs. Their implementations
  remain outside this packet.
* The external exponent parser supplies the reader increment Location.
  Its arithmetic checks converge with the separate parse_number overflow
  check. Confirm matching path suffix, line and column against compiler
  data and the executable's relocated pointer.
* Two reader specializations at `0x1d77b70` through `0x1d77ef0` have
  identical unlinked code. The caller at `0x1d786d0` pairs the first
  map and sequence terminators with peek_error at `0x1d75420`.
  The independent callers at `0x2631fc0` and `0x26f8c40` pair the
  second map and sequence terminators with `0x1d75490`. Require all
  three call edges and reject the other reader in each caller.
  Keep both compiler aliases for every body. No witness gets byte credit.

## Results and replay

The raw comparison improves from 5,850 equal bytes to **6,126 of
6,126** after placing 48 PLT32, 12 PC32 and 12 GOTPCREL operands
without masks. All CIEs and unwind programs agree separately. No
entry has an LSDA. Each one-byte shift fails. Perturbing each operand
by eight bytes gives 76 differences in 72 independent tests. All 684
alternative bindings fail with 2,381 differences. Flipping one bit
at each compiler offset produces a mismatch or a rejected operand.

From the repository root with Rust 1.95.0, cached dependencies,
Python 3.14 and Capstone 5.0.7 run

```sh
set -e
p=research/work-items/RE-002-node115-json-parser-terminators-link
out=$(mktemp -d)
for n in 1 2; do
    CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$out/$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records separate clean builds.
Neither node nor probe was executed. Other parser methods, data and
whole-ELF identity remain open.
