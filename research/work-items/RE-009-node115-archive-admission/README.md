# RE-009 · Archive block admission and range projection

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

The [wire reader](../RE-009-node115-archive-block-payloads/README.md)
can inspect synthetic blocks with inconsistent headers. The new
[checked type](../../../src/node115-db/archive-block/checked.rs) rejects
these during the first field, before consuming receipts. The
[native reader](../../../src/node115-db/archive-block/reader.rs) uses
the checked type under the optional native feature.

## From wire to checked block

Both calls through 0x64e25a8, at 0x19693ee and 0x1969b95, resolve to
0x41d5d90. Its first operation calls 0x176cc20. This takes the 0x368-byte
input that 0x17b844e copies and emits 0x378 bytes. The 0x300-byte header
is preserved. The supplied hash moves from +0x300 to +0x309 and the stores
at 0x176cda1 and 0x176cdac set the preceding word and byte to 2 and 1.
The transaction vector moves from +0x320 to +0x330. The loop at
0x176efd0 passes a 0x130-byte signed pair to 0x176d6c0 and advances the
destination by 0x150. These sizes fit a populated once_cell hash cache
and five Alloy signed envelopes with the std feature. The exact type
names and library versions remain inferences.

At 0x41d5de7, 0x1426dc0 encodes the header through 0x1427910, uses a
136-byte rate and applies the 0x01 and 0x80 padding bytes. The two
16-byte comparisons fail to 0x41d5f85 on any difference from the
supplied hash. The RLP encoder matches the published Header encoder
after relocation. Its field order and the offsets below constrain the
interpretation of the later comparisons. All header offsets are relative
to rsp+0xd0 in 0x41d5d90.

| Offset | Check | Evidence |
| --- | --- | --- |
| +0x80 | Equal ommer hash and zero ommers | 0x41d5e2f calls 0x432b940. 0x41d5f1b requires zero length and 0x41d5f26 loads the hash. Empty list constant at 0x457d80. |
| +0xa0 | Empty trie root for number zero, 32 zero bytes otherwise | 0x41d5ec0 reads number at +0x220. 0x41d5ecd clears the vector and 0x41d5ed7 reads the upper half of the root at 0x457c40. |
| +0xc0 | Equal ordered transaction root | 0x43140f0 indexes at stride 0x150. 0x3ef37d0 dispatches through 0x7bec18 to untagged legacy or typed 1 through 4. 0x41d5f54 loads the expected root. |
| +0x27c | Equal optional withdrawals root | 0x41d5e57 checks the absent vector sentinel. 0x1439bc0 supplies the present root. 0x41d5feb and 0x41d6007 override the expected value and presence at number zero. 0x41d6009 checks presence before the bytes at +0x27d. |

The common rejection writes 0x165 and failure tag 1. Success copies
0x378 bytes at 0x41d606a. No comparison with the height key appears in
this block check. Neither receipt consistency nor signature recovery is
claimed. The Rust error text for the rejected block is local.

## Both precompile maps

The map and pair sequence arms converge on 0x2da77c0 for address keys
and 0x2dabca0 for input keys. Allocation caps 0x4924 and 0x2e8b correspond
to one MiB divided by the respective strides 56 and 88. These constrain
initial reservation. The sorted builders check adjacent keys before
choosing the representation. The small input sort compares bytes first,
then gas at +0x20. The adjacent comparison checks gas, length and bytes.
Lengths through 64 use a deque followed by shrink_to(0). Longer lists
select a tree and the high-bit sentinel. The implementation uses the
existing [L1Map](../../../src/node115-base/src/l1_map.rs).

This replaces the wire model's two plain tree maps. The extra eight bytes
in the outer map and sixteen in the checked header account for the
difference between the earlier 968-byte wire row and the 992-byte
checked row. 0x2781863, 0x2781897, 0x27818ba and 0x27818e8 locate body,
receipts, system transactions and outer map at +0x330, +0x378, +0x390
and +0x3a8 respectively.

## Task boundary

The [key evidence](../RE-009-node115-block-table-keys/README.md) binds
the task descriptors and point/range paths. 0x269870b and 0x2698713
encode decoder failure with 4 and 2. 0x2698ff8 writes the same absent
tag as a missing pin. In 0x2b2be60, 0x2b2c08b places tag zero in the
next word, retaining the height from 0x2b2c05c. The error display
jump table at 0x47b390 selects the invalid height message for zero.
A task join error at 0x2a19436 instead returns 2 and 2. The synchronous
reader covers the blocking body. Tokio scheduling, cancellation and
the join error payload remain outside this implementation.

0x2b232fd and 0x2b23309 clear the limit and reverse flags. The scan
admits valid rows into 1,000-byte pairs. 0x231bc90 advances by 0x3e8
and uses memmove on the trailing 0x3e0 bytes. The caller's location
0x6444f08 names evm_rpc/src/evm_store.rs at 465:39. Its checked
end-minus-start-plus-one at 0x2a0ad1f and final count comparison at
0x2a0b0ec can both lead to tag 9. The inner reader location 0x6445168
names db/src/block_reader.rs at 45:114. The task returns valid rows
without enforcing this RPC count. The probe uses the
[EvmBlocks route](../RE-009-node115-db-router-callers/README.md).
The connection from that constructor to every reader instance remains
to be established.

## Complete comparisons

[Records](records.json) preserve instruction sites, operands, target
bytes and source offsets into [rebuilt.hex](rebuilt.hex). The verifier
checks live FUNC symbols and resolves same-address aliases. Only
four-byte PLT32 and GOTPCREL fields with addend −4 are masked on the
matches. Every operand has an expected destination or slot. The four
new functions are Rust dependencies.

| Function | Target | Raw equal | After relocation checks |
| --- | --- | --- | --- |
| Address deque shrink | 0x24d2dd0 | 301/327 | 327 |
| Input insertion sort | 0x26ce820 | 549/557 | 557 |
| Pair iterator drop | 0x28262a0 | 170/194 | 194 |
| Projected buffer guard drop | 0x2304b90 | 170/190 | 190 |

Header encoding, input deque shrink and both deque guards were already
registered. The projection at 0x231bc30 has 350 raw equal bytes of
514. Its capacity comparison uses different instructions, shifting
later operands. The point, scan, block conversion, block validation and
map builders also differ. The verifier retains all seven exclusions.
The [symbol diff](symbols.diff) records the compiler name changes for
both previous archive packets. No whole-component identity claim or
milestone change follows.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0. In each of two target directories
18 archive tests passed in debug and release. The native release binaries
had the same SHA-256. The static check binds 28 complete FDEs with 286
changed instructions, table entries and data constants plus nine slot
redirects. Eight matched entry mutations and 43 masked redirects were
rejected. The two earlier archive packets reproduced.

Proof of change: The [tests](../../../src/node115-db/archive-block/tests/admission.rs)
build synthetic MessagePack with explicit header RLP, test independent
root changes under recomputed seals and construct a one-leaf transaction
trie for each envelope type. The [probe](probe.rs) retains an Rpc handle,
distinguishes the shard and prefix, checks corrupt entries and gaps,
includes both u64 extrema, and reads the rows again after reopen.

Runtime logs: [Offline checks](validation.txt). The captured node was
only read. Run with the locked dependencies cached and the native archives
specified in the log or build the bindings from their locked source.

```sh
set -e
a=research/work-items/RE-009-node115-archive-admission
bash "$a/check.sh"
(cd "$a" && sha256sum -c MANIFEST.sha256)
```

check.sh compares the regenerated records.json with legacy symbol hashes
(`17h<16 hex>E`) and `.llvm.<N>` suffixes normalized. The probe's first-party
crates are path dependencies outside this packet's workspace, so Cargo derives
those hashes from the absolute checkout path and they differ between clones.
Every other field and rebuilt.hex must match exactly; `--write` leaves the
files unchanged when only those hashes differ.

Other packets pin rebuilt.hex and records.json by digest:
RE-002-node115-deps-wave-copies/selection.json (checked by
tests/test_deps_wave_copies_115.py), RE-009-i3910-storage-relocations-wave4
inputs.json and research/byte-windows.json. A commit that rewrites either
file re-pins them in the same change, after confirming that the bodies and
records those packets read are unchanged.


The [stored diagnostic follow-up](../RE-009-node115-stored-archive-errors/README.md)
refreshes the native build and preserves the earlier measurements.
[Current reruns](../RE-009-node115-stored-archive-errors/validation.txt)
cover both build directories. The original logs above predate the change.
