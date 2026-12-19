# RE-001 #3929 · EVM pool selection and the result after trimming

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Source baseline
7abdf5971d with the [replacement inventory](../RE-001-node115-evm-pool-replace/).
No captured program or probe execution.

## Evidence

Three distinct FDEs call 0x434daa0 through RELATIVE slot 0x64e7000
at 0x2a1ea0e, 0x4fb881e and 0x4fb964e. [records.json](records.json)
retains caller extents and bytes, both bodies, the compiler fields,
resolved operands, CFI and LSDA, helper comparisons and negative results.
[body.bin](body.bin) holds the new compiled function only.

The 499-byte FDE ends at 0x434dc93. No other target FDE has those
bytes. The first copy saves 20 bytes at input +336. At 0x434daf3 the
[cache selector](../RE-001-node115-evm-pool-lookup/) receives the
336-byte transaction. The function saves all 32 bytes of its result.
The flag selects state +0x2240 or +0x25f0. The timestamp copy reads
12 bytes at +96 through the first context pointer. At 0x434db7f
[insertion](../RE-001-node115-evm-pool-insert/) consumes the transaction
with the last argument set to one. Its count threshold is 10,000.

When insertion returns true, the call at 0x434db9b reaches 0x433dc40
through slot 0x64e6e10. The caller saves the word at result +152
and releases two reference-counted fields at +304 and +520. The trim
call at 0x434dc0e takes this word and the literal small (0x7cab1f,
five bytes) or big (0x7cab24, three). Both branches then look up the
saved address and hash at 0x434dc20. Membership selects the 16-bit
value 418 for a hit and 356 for a miss. The result therefore tests
whether the transaction remains in the selected pool after any trim.
The application's names for the two values remain unknown.

## Implementation and limits

[submit.rs](submit.rs) is an independent compile-only layout probe.
[build.sh](build.sh) incorporates the Rust insertion and lookup from
their cited packets with the queue's transaction type. It uses two
independent locked dependency builds. Both produce identical hashes
for all 16 local objects. The reinsert witness preserves the false
argument used by 0x42119d0 at 0x421204a. It earns no window.

| Complete body | Raw positions equal | Outside compiler fields |
|---|---:|---:|
| 0x434daa0 submit | 437/499 | 435/435 |
| 0x4212270 insert | 517/589 | 513/513 |
| 0x4210e00 contains | 390/401 | 389/389 |
| 0x4551fd0 binary search | 489/509 | 489/489 |

Only the first row is new. The same build selects the other rows
through its symbols. The local position function is a five-byte jump
to the compared search body, an extra boundary. The selector and trim
are opaque calls through private six-byte adapters. The 528-byte return
layout at the fees boundary, the two Arc payload types, the prefix
used for state reads, the extra status payload and all field names
are probe choices. No identity for those types or the fee calculation.
The two compiled Arc drops are 33 and 63 bytes versus 30 and 803 at
0x5be3ec0 and 0x5bd46e0. The transaction cleanup is 1,090 versus 748
at 0x4354cc0. These remain gaps along with transitive helpers, data
layout and the final link.

The new comparison masks 16 four-byte PLT32, PC32 or GOTPCREL fields
with addend -4. Replay checks the names and every target displacement,
both literal contents, imports and five GOT bindings. CFI agrees outside
pointers and the exception table agrees byte for byte. A changed hit
code leaves the size unchanged but fails at +392. Reversing the labels
gives 495 bytes and using three codegen units gives 460. Shifted and
truncated starts and one bit flipped at each of the 499 positions fail
the combined comparison including operand checks.

## Updated denominator proposals

The [comparison](records.json) pins the preceding 3,652-member
snapshot and updates the single admission row. On that baseline EVM
has 590 members and 48 open. The newer [join](delta.json) uses the
catalogue at def335f8e2f3d0d17ca9337154fa2917b3a2c6b2 and checks
both replacement and admission against the ELF. It supersedes those
counts. Apply transfers as removals to the previous [members](../RE-001-node115-evm-pool-replace/members.tsv)
by start, then replace or add the ten upsert rows. Replay independently
regenerates the complete join, including extents, raw groups, addresses
of strings and panic records, caller samples and direct, GOT, indirect
and data edges. The eight additional edge rows supplement the prior
two operand tables. Keep retained addresses in component and numeric
start order. The reconstructed hashes cover the full streams including
the traversal before these registrations.

| Component | Proposed | Raw | Reloc only | Extent miss | Open |
|---|---:|---:|---:|---:|---:|
| bridge | 347 | 144 | 191 | 0 | 12 |
| evm | 596 | 170 | 378 | 0 | 48 |
| staking | 749 | 329 | 402 | 6 | 12 |
| dex-registry | 645 | 182 | 460 | 0 | 3 |
| l1-shared | 582 | 47 | 488 | 0 | 47 |
| info-api | 551 | 99 | 452 | 0 | 0 |
| evm-rpc | 170 | 10 | 146 | 0 | 14 |
| Total | 3640 | 981 | 2517 | 6 | 136 |

One bridge body moves to foundation and 19 l1-shared bodies move to
action-wire or dependencies. Six EVM and two info-api bodies enter.
The dex-registry comparison at 0x4042ae0 also moves from open to
relocation-qualified. The raw column retains existing catalogue
placement qualifications. Physical ranges count once. 53 have raw
peers, and 3,857 indirect sites remain. Unassigned code and dispatch
prevent an identity claim. No gate or total_function_windows change.
Next resolve the trim caller at 0x42119d0.

## Replay

From repository root, Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0, Rust 2024, opt-level 3 and overflow
checks. The compiler emits relocatable objects without a final link.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-submit
bash research/work-items/RE-001-node115-evm-pool-queue/build.sh
bash "$p/build.sh"
python3 -B "$p/replay_submit.py"
python3 -B "$p/refresh.py" --cache
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

Use --cache only after a fresh graph scan of this digest.
Keep the frozen revision accessible to Git. Regenerate the comparison
with --write --register, the join with --write, then make catalogue.
