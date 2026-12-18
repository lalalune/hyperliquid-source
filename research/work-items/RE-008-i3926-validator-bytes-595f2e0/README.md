# RE-008 #3926 · Consensus validator byte counters at 0x595f2e0 and cleanup at 0x594aee0 and 0x594e400

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component consensus. Source base c4898211e5a91753f8175161261137a5c96d13eb.
Static ELF comparison. Neither the capture nor the inspection link runs.

## Evidence

What creates the three shared handles released together on the server path?
The earlier [notify owner](../RE-001-node115-foundation-notify-owner/)
identifies two identical finalizers through slot 0x64e6f10. The constructor
here pairs two distinct names with that same type of object.

All coordinates are ELF VAs. The calls at 0x2af1e4b and 0x2cbd51e both
use RELATIVE slot 0x64e7498. Each enclosing FDE also references a Location
for node/src/consensus/server.rs line 83 column 40. In the complete
[0x595f2e0,0x595f482) FDE the first allocation takes two counts of one
and the caller's 24 bytes. The next two allocations copy 28 bytes from
0x9383f5 and 32 from 0x4578c0. Calls at 0x595f38c and 0x595f3da take
those owned strings to the same constructor at 0x595e810. Output order
is the shared tree, consensus_validator_tx_bytes, consensus_validator_non_tx_bytes.
Unwinding the second counter creation releases the first counter before
the tree. On failure of the initial allocation it is the original tree
that needs dropping. [Raw output](offline.log) includes the landing pads,
operand destinations, both callers and the separate constructor mismatch.

The intermediate constructor puts an absent record at rsp+0x90. The
cleanup call at 0x595eb78 passes that address to the complete
[0x594aee0,0x594af17) FDE. Here 2^63 skips all work. Zero skips buffer
release but still tests the callback at +0x38. Other valid capacities
reach slot 0x64df4a0 first. A non-null callback takes an indirect tail
jump through two loads. Its possible destinations remain unknown.
The compiled intermediate constructor has a direct call to the matching
cleanup symbol too.

A different unwind edge at 0x595ebeb passes the unfinished allocation
at rsp+0xe0 to [0x594e400,0x594e5b7). This cleanup drops the four
tables and the name, checks the pending record and may call through
the embedded callback. It reaches 0x59538f0 for the optional writer
on both ordinary and exceptional paths. Two direct table cleanup calls
reach 0x4ecfb90 and 0x4ecfb50. The checker compares both helpers
outside their single sized-deallocation calls and verifies those slots.
Neither helper gets additional credit.

## Implementation and comparison

[metrics.rs](metrics.rs) uses the shared-tree interpretation from
[lock finalizers](../RE-001-node115-foundation-lock-finalizers/).
[build.sh](build.sh) adapts the MIT notify owner layout in a temporary
crate, distinguishing the observed byte, integer and 0.2 at the front
and the two constants and function pointer after the first table. It
uses the batch 23 sized allocator adapter and the locked node115-base
writer type. The Rust key, table types, callback signature and field
names are hypotheses. The constructor does not inspect individual keys.

| FDE | Size | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x595f2e0 | 418 | 363 | 346/346 | 18 |
| 0x594aee0 | 55 | 52 | 51/51 | 1 |
| 0x594e400 | 439 | 403 | 391/391 | 12 |

The first two rows come from the split build with inline threshold 75.
For the third, the same declarations become a local module with
threshold 100. This gives direct calls to the writer destructor.
The local build gives 416 bytes for the constructor because its two
Arc cleanup calls are now direct. The split build gives 197 bytes
for the allocation cleanup. No simultaneous match is implied.

The concatenated [object bodies](bodies.bin) retain the original RELA
fields. [census.json](census.json) records the PC32, PLT32 and GOTPCREL
four-byte offsets and addends. Applying S+A-P restores all 912 bytes.
The two loads per name overlap by four bytes for the first string and
are adjacent for the other. The rename build substitutes rx for tx.
It reproduces all 418 object bytes and fails the required literal check.
Both linked calls reach one create symbol. The checker rejects a low-bit
flip at every byte and both extent mutations per function.

Constructor CIE, LSDA and CFA program agree. Object and linked FDEs
have four extra DW_CFA_nop bytes recorded as padding. Both cleanup unwind records
match exactly. No vtable is resolved by the indirect tail jump.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33, offline locked dependencies. Use fresh
directories. Initial capture used --record.

```sh
set -eu
p=research/work-items/RE-008-i3926-validator-bytes-595f2e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/validator-bytes-595f2e0-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
```

## Limits

Each inspection link tolerates unresolved allocator symbols. The split
build gives 1064/1006 bytes for create, 506/490 and 890/219 for the
Arc finalizers and 635/139 for tree drop (compiled/target). The local build gives 383/163 bytes
for the writer destructor. None is
credited. The exact TLS initialization, allocator implementation,
production types and whole-image placement remain open. No gate change.
Next separate construction of the temporary tables from the record move
and compare cleanup ordering and stack slots at 0x595e810.
