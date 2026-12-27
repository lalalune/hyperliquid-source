# RE-006 #3915 · Expire priority in a price level

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Base `6a0b945837`. The [orderbook list](../RE-006-i3915-orderbook-function-inventory/inventory.tsv)
assigns this function by its callers. Names, the original crate boundary
and the unread slab suffix remain inferred.

## What distinguishes the two copies

The [earlier expiry model](../RE-001-i3906-foundation-dec24-wave29/README.md)
reproduces the 2,792-byte function at `0x23fea20`. The corresponding
operation in the two insertion and four cancellation paths below spans
`0x518e690..0x518f039`, 2,473 bytes. It was a helper boundary in the
[perpetual removal probe](../RE-006-i3915-levelperp/README.md).

[compile_prune.py](compile_prune.py) reuses the MIT model and changes two
inputs. It gives the caller a [slab reference](slab.rs) and lets rustc
decide whether to inline the occupied-entry removal. The existing harness
and its original comparison remain unchanged. The compiler can already
produce the body for a reference to the vector alone. The 40-byte field
span comes from the callers and does not establish the type of the last
two words.

| Slab argument | Occupied-entry removal | Compiler bytes |
| --- | --- | ---: |
| Slice | Forced inline | 2,792 |
| Slice | Compiler choice | 2,489 |
| Slab | Forced inline | 2,792 |
| Slab | Compiler choice | **2,473** |

All four builds use rustc 1.95.0, overflow checks and ThinLTO, with six
codegen units in the helper crate. The first also reproduces the earlier
stored compiler bytes exactly. The build stages the same three vendored
dependencies inside its temporary workspace to stabilize compiler symbol
hashes. It uses the existing lock and an empty Cargo home.

## Caller evidence

[verify.py](verify.py) decodes each caller from its FDE boundary. All six
supply the address of the book field at +0x80 as the third integer argument.
The two insertions first keep that address in R13. At `0x518e6b3` the
callee reads the length from RDX+16. At `0x518e6c0` it loads the data
pointer from RDX+8. The slot stride is 272 bytes.

| Caller pair | Call sites |
| --- | --- |
| Spot cancellation | `0x58e1a59`, `0x58e2599` |
| Perpetual cancellation | `0x58e3142`, `0x58e3d82` |
| Insertion | `0x5911929`, `0x5911bc9` |

The helper advances through expired slab entries. Crossing one clears
the priority index and chronological queue. Otherwise it consumes due
queue entries. Only a live key also removes the sorted prefix through
that key. Keys order larger priority first and break ties by increasing
order ID.

## Independent object comparison

[objects.bin](objects.bin) and [records.json](records.json) preserve the
compiler sections before placement. Each direct callee is selected by the
exact symbol on the corresponding relocation in this same build.

| Role | Target | Size | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| Expiry | `0x518e690` | 2,473 | 2,395 | 2,393 / 2,393 |
| Remove by key | `0x4de02d0` | 613 | 594 | 589 / 589 |
| Collect | `0x5ba3a60` | 641 | 593 | 585 / 585 |
| Remove occupied entry | `0x4da8860` | 416 | 373 | 372 / 372 |
| Consume tree entries | `0x51da3a0` | 938 | 906 | 906 / 906 |

All five parsed unwinds agree. The expiry FDE has 84 bytes and its
exception table has 20. Only the expiry function gets a new window.
The other four are existing comparisons. The 3,136-byte perpetual
cancellation callers still differ from their existing Rust probes.

## Target-assisted placement

The verifier computes [placed.bin](placed.bin) before comparing the expiry
body. It uses the four matching constants, round and deallocation slots
and unwind import from the other expiry function. It selects the four
direct addresses from the [map removal](../RE-001-node115-map-removal-references/README.md),
[collection](../RE-002-i3929-sysroot-peer-relocations/README.md) and
[level clone](../RE-006-i3915-level-clone-family/README.md) records.
These address choices were informed by prior #115 analysis. The 20
field calculations use compiler offsets, zero fields and addends.
All 2,473 bytes then agree without a mask. This establishes consistency
with a known layout. Independent linking, the original types, complete
nested operands and the identity gate remain open.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12 and rustc 1.95.0,
run offline with the pinned node available as read-only data.

```sh
set -eu
p=research/work-items/RE-006-i3915-priority-expiry
export CARGO_NET_OFFLINE=true
mkdir -p work
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/verify.py" --rebuild --controls > work/priority-expiry.log
diff -u "$p/offline.log" work/priority-expiry.log
python3 -B tests/test_priority_expiry_115.py
```

The [transcript](offline.log) contains all bindings and negative controls.
Without `--rebuild`, the verifier replays the stored sections. Compiler
intermediates stay under `work/`. The linker is replaced by `true`.
Neither the captured node nor a probe runs.
