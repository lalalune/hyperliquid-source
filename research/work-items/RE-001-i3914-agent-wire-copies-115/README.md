# RE-001 #3914 · Agent MessagePack writers and buffer layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3fbf9e2bd91. Static ELF reading and offline interpreter only.

## Which layouts produce the same bytes?

| Agent | Buffer | First start | Second start | Bytes | Map flag |
| --- | --- | --- | --- | ---: | --- |
| Main | owned | 0x3be8dd0 | 0x2896630 | 544 | +27 |
| Main | borrowed | 0x3be8ff0 | 0x28964b0 | 369 | +11 |
| Extra | owned | 0x3be94c0 | 0x2896dc0 | 771 | +27 |
| Extra | borrowed | 0x3be97d0 | 0x2896be0 | 474 | +11 |

The owned serializer stores capacity, pointer and length at +0/+8/+16.
The borrowed one holds a pointer to those words at +0. Each MainAgent
function compares the mode byte at instruction +0x2c. Each ExtraAgent
function does so at +0x39. The comparison controls the map or array header.
Changing its immediate from zero to one in interpreter memory changed
the first array header into a map header at all eight entries.

The first 12 bytes of MainAgent hold the optional timestamp, followed
by the address. ExtraAgent has a 24-byte name prefix. The shared Rust
encoder now exposes MainAgent too. It omits the absent expiration in
both modes. A present timestamp precedes the 42-byte address string.
The extra name, when nonempty, precedes both. Existing ExtraAgent
vectors and the original [mutation log](../RE-010-i3914-agent-wire-emulation-115/offline.log)
reproduce unchanged.

[216 cases](vectors.tsv) cover empty and nonempty prefixes, capacity
growth, absent dates, leap seconds, extended years, fractional precision,
UTF-8, NUL, and both sides of the 32, 256 and 65,536 byte name boundaries.
The two output columns surround the exact name payload reconstructed from
the hex pattern and repeat count. The interpreter first compares every
byte and the result tag against the independent model, then saves a
lossless representation of the common result. The Rust test checks fresh
and appended output. [864 traces](execution.tsv) are summarized by entry.
Allocator, byte-copy and reserve hooks use synthetic memory. The borrowed
paths interpret the fallible growth routine through its allocator calls.
Allocation failures and invalid input layouts are outside this comparison.

## Compiler evidence

Two independent [builds](build.sh) reuse the locked MIT harnesses for
[Main](../RE-010-node115-main-agent-serialize-identity/),
[borrowed](../RE-010-node115-agent-serialize-borrowed-identity/) and
[Extra](../RE-001-node115-l1shared-low-extra-agent-map/). Both reproduce
the archived object records. [All eight frames](fields.tsv) match with
3,981 raw bytes equal of 4,316 and all 3,948 outside compiler fields equal.
The 18 previously unrecorded data references resolve to the key and Time
literals. The 16-unit Extra build adds four trailing CFA zero bytes.
Eight units reproduce the target frame. Both borrowed Main compiler
alternatives are retained.

[74 first-hop operands](calls.tsv) include 20 matching references to
two reserve functions. Eleven have fixed differences and 43 have unequal
extents. Emulation exercises node instructions independently of those
compiler discrepancies. No gate or ownership changes.

## Offline reproduction

Run from the repository root with rustc 1.95.0. The integration test
requires the checked-in vectors. Only static replay requires the node.

```sh
p=research/work-items/RE-001-i3914-agent-wire-copies-115
d=$(mktemp -d "$PWD/work/agent-copies.XXXXXX")
bash "$p/build.sh" "$d"
python3 -B "$p/verify.py" "$d" | diff -u "$p/offline.log" -
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir "$d/test"
old=research/work-items/RE-010-i3914-agent-wire-emulation-115
python3 -B "$old/verify.py" --check | diff -u "$old/offline.log" -
```

Change type is non-UI. See the [comparison log](offline.log) and the
[Rust test](../../../src/l1-shared/tests/agent_wire_copies_115.rs).
