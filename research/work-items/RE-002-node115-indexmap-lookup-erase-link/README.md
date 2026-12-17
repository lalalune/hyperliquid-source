# RE-002 · IndexMap lookup and swap removal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two historical FDEs agree on all 961 bytes after placing 21 compiler
fields, up from 880 raw equal bytes. The scope covers the
[Wave 3](../RE-002-node115-thinlto-wave3-census/) 205-byte shared
lookup at 0x4716d90 and the [Wave 6](../RE-002-node115-rust-vendor-wave6-census/)
756-byte swap removal at 0x3ed5120.

## Placement evidence

* The public IndexMap 2.10.0 library H build produces the same
  unlinked bodies and field layouts. Four lookup symbols share
  the machine code. The four nearest independent location uses
  bracket the lookup and agree on map.rs line 762, column 26.
  Of the shared methods only one references the exact compiler
  search symbol used by the removal.
* The caller at 0x3be8990 passes the same receiver and key registers
  to the read and the removal adapter 136 bytes later. The read
  result supplies a 16-byte load and a four-byte load. Both callers
  independently use the [20-byte hash](../RE-002-node115-indexmap-hash-calls-link/)
  at 0x4717440. The removal adapter forwards that hash to the measured
  swap.
* Two matching 300-byte hashbrown find helpers use a 64-byte bucket.
  All disjoint direct users of the two helpers call 0x3ee6e80.
  The test assigns the unused sibling 0x3ee6d50 to the shared lookup
  and removal. This is an elimination hypothesis. No claim of unique
  Rust type identity follows. The final comparison tests both transfers.
* Two flanking raw-table location references choose one descriptor
  group. Independent pairs of load instructions choose the associated
  error message. The [report](linked-comparison.json) retains all
  witnesses and candidates. Both measured callers are excluded from
  the outside search.

The [field report](partial-comparison.json) contains no unresolved
fields. All 56 alternative destinations, 21 shifts by eight and 961
one-bit mutations fail. The final comparison has no masks. Helper
bytes and complete library identity remain outside this result.

## Offline replay

Use the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through the locked build with Rust 1.95.0, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Keep its shell variables. Run once per fresh root.
Select the library H build containing the 2.10.0 source marker to avoid
any stale 2.7.1 objects. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-lookup-erase-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps"
```

The [offline log](offline.log) covers both reruns.
