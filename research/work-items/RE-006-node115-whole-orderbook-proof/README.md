# RE-006 #3915 • #115 cancel-by-client-ID batch to book

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. Static offline work.
The [cancel-by-id comparison](../RE-006-node115-orderbook-cancel-by-id-match/README.md)
stopped at two direct callers. This packet binds those callers to the compared
action-dispatch wrappers and rebuilds the conversion they share.

## Registration candidate

`0x5b31050..0x5b311a4` is a complete 340-byte FDE. Independently written
`convert.rs` produces one Vec SpecFromIterNested section with 325/340 bytes
equal before placement, 320/320 outside relocation fields and **340/340
after placement**. The candidate is the collection specialization alone.
The enclosing Rust function, allocator shim and main have no identity claim.

The object supplies four GOTPCREL and one PLT32 fields, each with addend -4.
For the three allocator/error symbols the verifier uses existing foundation
window addresses, checks their target hashes and finds unique RELATIVE slots
in .got. It resolves _Unwind_Resume by dynamic symbol and jump slot and
checks the corresponding PLT instruction. Each displacement is S+A-P.
No target instruction bytes supply placement values. No masks. This depends
on the existing foundation attribution and the specified placement address.
The two frees include the allocation-error cleanup. Object and placed body
hashes, all raw differences and relocation offsets are in [offline.log](offline.log).

## Observed bindings

| Dispatch | Batch | Converter | Result collector | Per-item loop | Compared cancellation |
|---|---|---|---|---|---|
| 0x5133120 | 0x556f2c0 | 0x5b31050 | 0x5b31ea0 | 0x5864a40 | 0x55f77c0 |
| 0x5132f80 | 0x556f420 | 0x5b31050 | 0x5b320d0 | 0x5866670 | 0x55f8530 |

The converter returns to the batch before the batch calls its collector.
Dispatch +0xba calls the batch and +0xc4 checks 0x1a2. At batch +0x1e
the unsigned length threshold is 10001. At or above it the batch frees
nonempty-capacity storage using capacity times 20, writes the length at
output +24 and returns tag 0x158. Below it, the converter takes a 20-byte
stride, copies input +16..20 to output +0..4, stores 1 at +8 and copies
the first 16 bytes to +9..25 in a 32-byte stride. Ranges are half-open.

The batches saturating-add converted length at +0x16c0 or +0xb50.
The GOT predicates resolve to the l1-shared pair 0x421a520 and 0x421a3c0.
If either succeeds they copy twelve bytes from +0x60 to +0x4df8 or +0x4288.
The collectors allocate 112 bytes per item. The loops step by 32 input
bytes and 112 output bytes, call the corresponding cancel body at +0x137
and compare the result with 0x1a2. Both cancel bodies access a counter
eight bytes after the respective batch counter. This layout pairing
corroborates the direct edges. The names asset, client ID, batch attempts
and successful cancellations are inferences from these layouts and the
two compared endpoints. The enum and field names are reconstruction choices.

The verifier decodes actual FDE PC ranges via .eh_frame_hdr and CIE
encodings. It checks local branch destinations, normal call sets, LSDA
call-site ranges and landing-pad reachability, and all 39 call instructions
across the seven intermediate FDEs. No other RIP-relative data operands
occur there. The per-item call unwinds to loop +0x1dd, with a capacity
guarded free and resume. The collector's loop call unwinds to +0xdb,
which calls 0x5b0c670, already compared under abci. Its own protected call
routes to +0xe8 (panic in cleanup). This is shared cleanup use, with no
ownership reassignment. CFG reachability is structural and treats calls as
potentially returning. It does not evaluate action filters or prove rollback.

## Scope and limits

The base inventory joins 521 exact extents to orderbook and four to
foundation. 224 have no exact window. Another 101 orderbook windows start
outside that inventory. The dispatch-to-cancel paths independently establish
use of seven intermediate FDEs (2,650 bytes) with zero catalogue overlap
on the base. Only the two batch bodies were in the inventory, both as
bracket leads. The other five are dependencies even if shared elsewhere.
These counts cannot establish total module size or exclusive ownership.

Six intermediate bodies (2,310 bytes) still lack compiler comparisons.
The existing wrappers and cancel endpoints are checked against catalogue
hashes and selected instructions, without rebuilding them. Transitive
callees, observer vtable targets, other lifecycle paths, full data ownership,
unwind byte identity and whole-ELF placement remain open. No gate changes.

## Evidence

Change types: non-ui

Test results: Linux AMD64, base above plus this packet. Run from repository root.
The submitted revision is recorded in the submission. The compiler runs
with `--edition=2021 -O -Clto=thin -Ccodegen-units=16 --emit=obj`.
No linking, node execution or dependency downloads.

```sh
p=research/work-items/RE-006-node115-whole-orderbook-proof
make doctor
make verify
make reproduce
python3 -B "$p/verify.py" --scope > work/whole-orderbook.log
cmp "$p/offline.log" work/whole-orderbook.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [verify.py](verify.py) rejects a redirected recording
batch call to the timed collector and a flipped first object byte. The
second comparison in the log is deliberately corrupted. Omit `--scope`
to replay the proof independently of changes to the inventory join.

Runtime logs: [compact static comparison and controls](offline.log).
