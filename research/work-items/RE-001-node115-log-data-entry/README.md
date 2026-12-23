# RE-001 #3929 · Log data map entry at 0x530c830

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference b226f7b60a. S3 residual with empty attribution. Does this map
entry select between hexadecimal text and a binary payload?

## Observations

[check.py](check.py) checks ELF virtual addresses. FDE 0x1342268
covers [0x530c830, 0x530c9ce) in .text. The next start is 0x530c9d0.
In 0x50b3f50, three loads into rdx and lengths in ecx precede calls
with the same stack map and output slot.

| Key | Bytes at | Load | Call | Target |
|---|---|---|---|---|
| address | 0x91b3d8 | 0x50b3fce | 0x50b3fe5 | 0x530cc70 |
| topics | 0x93e634 | 0x50b3ff9 | 0x50b4010 | 0x5307670 |
| data | 0x45a158 | 0x50b4023 | 0x50b403a | 0x530c830 |

The caller adds 24 to the topics pointer at 0x50b401f and passes it
in r8. The selected FDE writes a string key via 0x57cf860 or 0x57cf5d0.
At 0x530c8b4 it tests byte +10 of the referenced serializer. Both
arms use the same pointer and length at +8 and +16 of the value.

* Zero takes the branch to 0x530c939 and calls 0x57cf4b0.
* Nonzero calls 0x58603e0 then 0x57cf860. The former stores 0x7830
  at 0x5860424 (little-endian `0x`) and addresses the lowercase hex
  digits at 0x455d40 from 0x5860482 and 0x58604eb.
* The buffered path calls 0x531cd60. That body also calls 0x58603e0,
  uses 0x57cf5d0 for text and calls 0x57cf350 on the other path.
  The count checks at 0x530c895 and 0x530c929 branch on u32::MAX
  to 0x530c9a2. Location 0x64a46c8 points to 0x43ec7e, ending in
  rmp-serde/src/encode.rs, line 525 column 17. GOT 0x64df520 points
  to the addition overflow panic at 0x1681da0.

## Interpretation and comparison

The compiler symbol identifies serde_core SerializeMap::serialize_entry.
This is vendored-crates in the foundation allocation. The caller's keys
suggest an EVM log. [pair.rs](pair.rs) uses a string key and a wrapper over
alloy-primitives 1.7.3 Bytes with the observed human-readable and binary
paths. The independent
[alloy serializer comparison](../RE-002-node115-deps-wave-alloy-serde/census.json)
identifies the 451-byte caller as LogFlattenSerializer<T>::serialize.
The concrete generic source spelling remains unknown.

[build.sh](build.sh) uses locked RE-006 TWAP and RE-011 EVM block writer
dependencies. In disposable copies it exposes FallibleWriter and requests
inlining of rmp 0.8.14 write_marker. Without the inline hint the probe
gave 244 bytes. A Rust extern declaration of the formatter produced a
415-byte entry with a GOT call. An out-of-line Rust wrapper calling
[hex.rs](hex.rs) via a separate rlib gives a direct call. These are
probe choices. The wrapper is six bytes versus 387 in the target.

[objects.bin](objects.bin) holds the compiler output for this one FDE.
[records.json](records.json) records all 11 four-byte fields with addend
-4 (seven PLT32, three GOTPCREL, one PC32) and the observed destinations.
376/414 bytes agree raw and 370/370 outside these fields. The checker
also compares 16 decoded CFI rows and 24 LSDA bytes at 0x3a2a18.
It rejects one flipped bit in each code and LSDA byte and one truncation
(439 controls). The destinations are measured in #115. No independent
link or raw identity is claimed.

In this build only 0x57cf5d0 among the direct helpers agrees outside its own relocation
fields. [offline.log](offline.log) lists four extent mismatches. No helper,
caller, linked relocation, vtable, data or physical unwind credit. No gate
change. Independent comparisons already cover these five
destinations. See the [rmp link](../RE-002-node115-rmp-encode-link/linked-comparison.json)
for the two string writers and write_bin, the
[RPC comparison](../RE-011-i3924-eth-rpc-json-writers/records.json) for
const_hex::encode_inner and the
[block comparison](../RE-011-node115-evm-block-writers/census.json)
for the 331-byte alloy Bytes serializer at 0x531cd60. The write_bin
record names rmp 0.8.15. Next check whether a single dependency build
can reproduce the entry and all three rmp writers together.

## Reproduce

Static only, Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU readelf 2.42, rustc 1.95.0, ThinLTO, three codegen units, optimized
checked arithmetic. Checker adapted from the float-vector-pair probe.
Capture uses --record and registration uses --register then make catalogue.
Replay ignores compiler disambiguators in symbol names.

```sh
set -e
p=research/work-items/RE-001-node115-log-data-entry
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/map-a work/map-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
