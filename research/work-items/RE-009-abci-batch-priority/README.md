# RE-009 #3923 · Batch folds and checked action priority in apply_block

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `bb53a6b339475ec9dd89730c99fc68db864483fe`.
The [batch runner](../RE-009-node115-abci-batch-runner/README.md)
described the partition from disassembly. Can Rust reproduce the complete
classifier, including the order of the buckets and cleanup on unwind?

## Evidence

Six relocation-qualified bodies, zero raw-equal bodies, zero unmatched
final candidates. Across these six FDEs, 5,860 of 6,200 bytes agree raw
and 5,804 of 5,804 outside the 99 relocation fields. The first-party
partition and two batch folds account for 3,120 bytes. The other 3,080
bytes are dependency specializations, allocated to ABCI for research.
All coordinates are linked ELF VAs. The partition's indexed FDE spans
`[0x548c8e0,0x548ce2e)`. Direct calls at `0x5867b6f` and `0x58681ff` from
the two 881-byte batch folds reach it. The complete Rust STT_FUNC is 1,358
bytes, with 1,243 raw bytes equal and 1,230/1,230 equal outside 32 actual
four-byte object relocations. No other indexed FDE of that length qualified
in the lane [0x4303b90,0x6400000).

### Batch folds

Calls at 0x59614c4 and 0x5961924 from the two runner collectors
reach the following distinct monomorphizations. Each matches 836/881
bytes raw and 825/825 outside 14 call operands. The table lists byte
offsets relative to the exchange pointer.

| FDE | Gate | Flag | Tail | Admission | Action collector |
| --- | ---: | ---: | ---: | --- | --- |
| [0x58679a0,0x5867d11) | 0xd88 | 0xb9a | 0x3e28 | 0x560dca0 | 0x5b31fc0 |
| [0x5868030,0x58683a1) | 0x18f8 | 0x170a | 0x4998 | 0x560dbb0 | 0x5b324b0 |

One Rust build emits two different bodies. The displacements at
+0xd8, +0xe0 and +0xe7 increase by 0xb70, changing six unmasked bytes.
Swapping their targets fails. Both call the gate at 0x3c3cfc0 with the
batch, time and exchange fields. On success, admission receives two
copies of the 20-byte batch address and its nonce. A return tag other
than 0x1a2 clears the flag and drops the error. The partition runs
even on refusal. The action collector receives a reference to the
flag. The resulting 72-byte indexed rows skip sorting below length
two, use insertion sort through 20 and take the indirect long sort at
21 or more. Then 0x5961310 collects unindexed results.

### Priority and collection

The call at 0x548cd05 goes to the following collector. Its two unwind
calls at 0x5b6f746 and 0x5b6f7ce reach the same iterator-chain drop.
Each of these bodies also qualifies at just one FDE in the lane.

| Target FDE | Dependency | Raw equal | Equal outside fields | Relocations |
| --- | --- | ---: | ---: | ---: |
| [0x5b6ee00,0x5b6f7e1) | rust-alloc | 2450/2529 | 2437/2437 | 23 |
| [0x5b28650,0x5b28710) | rust-core | 152/192 | 148/148 | 11 |

The collector has four loads through the memmove GOT slot 0x64df568.
Seven direct references to 0x59d2e10 drop individual iterators. The
chain drop has seven more including a tail jump. No additional credit
for the individual iterator drop, reserve or output vector drop.

[priority.rs](priority.rs) consumes a vector of 144-byte rows. The target
tests for empty input before the loop, reads the two-byte discriminant
at row +32 and exits on 0x1a3. It loads the action pointer from +0 and
compares a dword at action +16 to 0x86. The next two predicates receive
the address of this same action field. Each taken arm appends the whole
row. The four stack vector headers and their conversion to iterator
descriptors distinguish predicate order from output order.

| Test in branch order | Header relative to rsp | Position in result |
| --- | --- | --- |
| equals 0x86 | +0x08 | 1 |
| 0x36c5b00 | +0x38 | 3 |
| 0x36c5680 | +0x20 | 2 |
| otherwise | +0x50 | 4 |

The collector at 0x5b6ee00 receives a nested chain with a leading word
of one and four 32-byte iterators starting at rsp+0xa0. The resulting
order agrees with the [independent merge trace](../RE-017-abci-item-prep-115/README.md).
The labels cancel and ALO follow the earlier runner's interpretation.
Only the addresses and ordering are established here. The probe's
discriminant model covers the dword test and leaves the predicate
implementations opaque.

## Implementation and comparison

[verify.py](verify.py) adapts the existing MIT
[batch fold probe](../RE-009-node115-abci-batch-fold/record.py). Its array
flatten emitted a different iterator descriptor. The probe now chains
the four vectors and shares the checked row type with the existing
upstream probe crate. An append function instantiates growth in that
crate. With a local checked row the four growth calls were direct and
the partition was 1,356 bytes. Sharing produces the four GOT calls in
the target. This describes a sufficient compilation context. The real
crate boundaries and full status type remain unknown.

[census.json](census.json) retains raw differences, input hashes before
the fold harness adds its padding module, FDE, both exception records,
control outputs and all bindings. [bodies.bin](bodies.bin) is the
concatenation of the six unaltered object bodies at offsets 0, 1358, 3887,
4079, 4960 and 5841. The script checks 4 PLT32/GOTPCREL/PC32 displacement
bytes per reference, addend -4, using independently decoded native operands.
It follows relative GOT slots, resolves memcpy and memmove by GLOB_DAT and
_Unwind_Resume via the PLT and checks one symbol per destination in
both directions within each body. Placing these operands in scratch copies recovers all
6,200 bytes. This placement is a consistency check. Only unplaced
bodies are comparison inputs. CFA programs, CIEs and all LSDA sites
(20, 16, 8, 6, 6 and 0) agree after the repository's unwind reader normalizes pointers and
binds rust_eh_personality to 0x5cad7b0.

The two iterator drops at 0x59d2e10, four vector drops at 0x562c460 and
five cleanup panic calls have equal helper shapes outside their own
relocation fields. Three helper comparisons remain unequal in the partition build.

| Helper | Object bytes | Target bytes |
| --- | ---: | ---: |
| Growth 0x5962fc0 | 38 | 100 |
| Chain collection 0x5b6ee00 | 2,584 | 2,529 |
| Status drop 0x5630000 | 253 | 842 |

For the collector and chain drop, the probe omits the padding module,
exports clear and discard operations and performs the stable index
sort in the runner. This changes which helpers are inlined elsewhere.
The 2,529-byte collector and 192-byte drop come from this second
build profile. The script follows their actual object references.
These are separate comparisons, with no claim of simultaneous layout.
The externally supplied malloc implementation remains unverified.

The growth FDE passes alignment 16 and size 144 to 0x5963650. Its
bytes are in the census. No recursive helper identity, vtable, external
library, global data, complete ABCI denominator or whole ELF claim is made.

### Outcome cleanup

The unindexing collector 0x5961310 calls 0x59557a0 at 0x59613e3.
This closes a previously unequal helper shape in the
[batch runner comparison](../RE-009-node115-abci-batch-runner/README.md).
The chain collector profile emits the 359-byte `drop_in_place<Outcome>`
specialization twice across two builds. The complete [0x59557a0,0x5955907)
FDE agrees at 343/359 raw bytes and 339/339 outside relocations. Its
CIE and CFA program agree exactly. Neither side has an LSDA or personality.

The byte tag is compared with 15. Higher values return through +0x15d.
For tags 0 through 15 the PC32 field at +0x1c addresses 0x937988.
For each table offset p, the corresponding object PC32 relocation
targets the same function section. Its addend minus p gives the case
offset. All 16 reconstructed signed displacements match the native
64-byte table, including repeated destinations. The verifier rejects a
bit flip at each table byte. The four GOTPCREL fields at +0x4f, +0x92,
+0xea and +0x159 resolve through 0x64df4a0 to 0x635de30, consistent
with the probe's sized deallocator. Its implementation is outside
this comparison.

Tag 0 iterates 48-byte elements with an inner discriminant test against
4. Tags 1 and 12 traverse 24-byte elements with different capacity
checks. Tag 3 scales by eight, tags 4 and 5 share a positive-capacity
test, and tag 15 checks for nonzero capacity. These support the probe's
ownership layouts without identifying every reply variant. The different
410-byte destructor at 0x5b232a0 already has a foundation comparison
and receives no additional window here.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and rustc 1.95.0 (LLVM 22.1.2), run the following offline.

```sh
d=research/work-items/RE-009-abci-batch-priority
rustfmt +1.95.0 --edition 2024 --check "$d/priority.rs"
python3 -u "$d/verify.py" >work/replay11
cmp work/replay11 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_abci_batch_fold_115 tests.test_abci_item_prep115
```

The script builds the locked vendored dependencies from
`src/node115-risk-spot-keyed-refresh/Cargo.toml` offline. It uses
the fold harness's rustc commands with edition 2024, opt-level 3,
overflow checks, single-unit base and up rlibs, ThinLTO PIE staticlib
with five codegen units and the existing (2,60) module. No captured
binary runs. Two builds must agree on object bytes and relocations.
For first registration on a tree without this packet's rows, run
`bash "$d/register.sh"`, then `make catalogue` and `make verify catalogue-check`.

[offline.log](offline.log) records changes to the 0x86 boundary,
routing to the last bucket and switching the middle two buckets.
All three fail the byte check. Reusing the second predicate in place
of the first passes the masked byte check but fails symbol binding.
Flipping one bit at each byte position fails either the unmasked
comparison or the destination check.

## Batch fold build and limitations

The original upstream restore helper takes ownership of the indexed
vector. Without padding and with two result-vector exports this gives
887 bytes and seven LSDA sites for both folds. The extra panic call
at displacement +0x330 is recorded with both complete negative
builds under `prior_fold_attempts` in the census. There is no mask
or credit for these unequal extents.

The successful fold profile uses the same exports and no padding.
It binds the collected vector as mutable immediately, borrows its
slice for sorting through the upstream crate and consumes it locally
to remove the indices. This reproduces the shared unwind landing pad
and the six LSDA sites. Omitting the flag clear after failed admission
produces two rejected 876-byte bodies.

In this profile 0x548c8e0 measures 1,336 bytes. Only the separate
partition profile qualifies there. The gate is external. Both admission
stand-ins are 75 versus 233 bytes and the status destructor is 253
versus 815. The long sort calls use different slots, 0x64e6438 and
0x64ebae8, resolving to 0x4f3cdd0 and 0x4f401e0. Their shared source
symbol is compared separately within each fold. Its body measures
320 bytes versus 284 at both targets. No helper is registered twice
and no single linked build is claimed. The identity gate stays open.
The exchange shard already records both admission functions under
`node115-fp-w9-exchange-560dca0` and `node115-fp-exchange-nonce-560dbb0`.
The [nonce map analysis](../RE-010-node115-nonce-map-identity/README.md)
independently associates them with exchange +0x3af0 and +0x4660,
also 0xb70 apart. Next recover how each action consumes the refusal
flag in 0x5867480 and 0x5865d80.
