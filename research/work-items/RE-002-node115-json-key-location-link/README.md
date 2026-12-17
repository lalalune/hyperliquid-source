# RE-002 · JSON map key overflow locations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Compare three 265-byte next_key_seed methods already present in the
[Wave 13 census](../RE-002-node115-rmp-serde-json-monomorph-census/).
The [Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
compiler object, section 7680, independently supplies the identical
unlinked body and eight fields for each [prior ID](windows.json).
All three retain vendored-crates attribution.

| FDE start | has_next_key | read.rs 570:9 | External caller |
| --- | --- | --- | --- |
| 0x1705510 | 0x17053a0 | 0x640aee8 | 0x16b4830 |
| 0x3f47c30 | 0x3f479f0 | 0x648c940 | 0x372e4f0 |
| 0x525c8a0 | 0x525c660 | 0x649fd30 | 0x4e2f950 |

## Independent placement

Exclude all three measured bodies together. Locate the
[previous map reader](../RE-002-node115-json-map-reader-link/) and
[six lookahead helpers](../RE-002-node115-json-container-lookahead-link/)
by unique full FDE matches. Decode the map reader and verify that
linking the compiler body to its own external references reproduces the
whole peer. Retain its six GOTPCREL values for the matching calls.

There are 45 equal source locations for the peer's read.rs line and
column. In the disjoint text ranges, 3,126 encodings of a RIP-relative
LEA into RDI followed by a call through the same overflow slot reference
43 of them. The [comparison](linked-comparison.json) records every hit.
This is a scan of this specific encoding. Other uses remain possible.

* The first and last callers invoke their own 355-byte lookahead at
  offset 39 and a 366-byte method at offset 112. The former also shares
  its read.rs address with the caller. Only one of the two locations
  missing from the scan lies between each pair of addresses. The first
  interval spans 0x6409408 to 0x640c070 and the last spans 0x649dda0
  to 0x64a41c8. This inference depends on local layout.
* The middle caller invokes the measured key reader at offset 138 and
  a 777-byte method at offset 284. The latter and the 195-byte key
  reader immediately preceding 0x3f47c30 agree on a location. The
  predecessor supplies the lookahead call. Each of the three candidate
  lookaheads is also the only previously linked helper in the preceding
  4 KiB.

## Results

The initial compiler bodies agree on 699 bytes. The
[prior peer result](../RE-002-i3929-vendor-peer-relocations/) retains
261 equal bytes at 0x525c8a0, raising the combined baseline to 727.
Replay both its accepted partial and rejected alternative after all
placements are fixed. With three PLT32, three PC32 and 18 GOTPCREL
fields resolved, all **795 bytes** match without masks. Each CIE and
FDE agrees. None has an LSDA. Each one-byte start shift fails.
Flipping a bit at every source byte fails comparison or invalidates
an operand. Moving each address by eight gives 25 differences in 24
tests. All 222 alternate bindings fail with 567 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached crates
for Wave 20 B.

```sh
set -e
p=research/work-items/RE-002-node115-json-key-location-link
export CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two retained compiler object
directories. Neither probe nor node was executed. Five more 265-byte
Wave 13 copies remain unresolved here. The exact original crate revision, caller
types, data layout and whole-ELF equivalence remain open.
