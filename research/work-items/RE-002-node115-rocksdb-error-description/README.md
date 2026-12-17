# RE-002 · Rust Error::description at 0x1695e80

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

An isolated Rust 1.95.0 ThinLTO build of the licensed
[rocksdb 0.21.0 Error](../../../src/node115-db/vendor/rocksdb-0.21.0/src/lib.rs)
reproduces the complete nine-byte FDE at `0x1695e80`. Both bodies have
SHA-256 `1e4ed268bbb17635735f00271500035a8dd2732548b89d3a643d52d7ac4f299d`.
All nine bytes are literal, with no relocations, masks, or linking.

## Distinguishing the method

A String or Vec accessor can generate the same two loads at +8 and +16
and a return. The evidence for this particular trait method comes from
its position in the error table.

1. The [table analysis](../RE-005-node115-subtrait-group-slots/) identifies
   an instance-specific message. At `0x1696010`, the target returns a
   reference into the value at +56 with table `0x6408ad0`. A [layout
   probe](probe.rs) with a 56-byte prefix and a trailing Error emits the
   same complete function outside its one table reference.
2. The target and probe tables describe size 24 and alignment 8. All nine
   pointer slots line up. The separate Display table shares the same drop
   and formatter. The +64 slot is `Error::description` in the compiler
   table and points to `0x1695e80` via a relative relocation in the node.
   This byte sequence occurs at exactly one complete nine-byte .text FDE.
3. The +24 Debug formatter reproduces all 153 literal bytes of
   `0x1695dc0`. The first two string references independently identify
   `Error` and `message`. The earlier h2 Deque compiler template has the
   same unplaced 177 bytes. Keep it as a separate historical observation.
4. A different compiler TypeId is expected for an isolated crate. The
   [comparison](comparison.json) retains both 16-byte values. The original
   Cargo graph, concrete type identity and C++ library build remain open.
   The accessor, other slots and the formatting code receive no credit.

## Replay

The verifier extracts the unmodified struct, Error and Display
implementations from the vendored [Apache-2.0 source](../../../src/node115-db/vendor/rocksdb-0.21.0/LICENSE)
into a temporary build directory. Rust tests exercise the borrowed string
pointer, empty and Unicode messages, embedded NUL, Display and source.
The verifier rejects all nine one-bit corruptions, both shifted starts,
other compiler slots and the adjacent target table. It never executes
the node. See the [offline log](offline.log).

```sh
set -e
p=research/work-items/RE-002-node115-rocksdb-error-description
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  root=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$root"
  python3 -B "$p/rebuild.py" --objects "$root"
done
```
