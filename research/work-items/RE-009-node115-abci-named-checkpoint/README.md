# RE-009 #3923 · Can a complete named checkpoint survive both writers?

Linux x86-64 node #115, ELF virtual addresses. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e8c5977910ee0351d9b310597604259ac1a4577b. Offline static interpretation.
All inputs are synthetic. No captured executable runs.

## Result

Both files reach the successful return in the file reader. In each case the
compact and expanded named writers independently emit the exact input bytes.
The [owned Rust codec](../../../src/node115-abci/src/state/named_checkpoint_typed.rs)
also reads and regenerates each file. All 58 Exchange values and 16 Locus
values have typed representations. Locus itself is the 59th Exchange field.
Each writer also emits the empty array `aux` in the Locus map.

| Frame | Bytes | Reader steps | Distinct Exchange arms | Unread | Writes per layout |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Populated](populated.rmp) | 36,144 | 1,336,255 | 59 | 0 | 75 |
| [Alternate](alternate.rmp) | 15,570 | 490,897 | 59 | 0 | 75 |

[frames.tsv](frames.tsv) records the input, boxed value, external records and
live-image hashes. The two image hashes include synthetic addresses.
[fields.tsv](fields.tsv) records the pair of call sites, target, output byte
range and value hash for each write. [execution.tsv](execution.tsv) hashes
sorted distinct instruction addresses as little-endian u64 words. The final
column separately hashes sorted records of entered FDE starts, exact extent
and body SHA-256. Entry at a start does not imply coverage of the full body.

## Reconstruction

1. [verify.py](verify.py) takes the two per-field writer outputs from each
   of thirteen replay tables. It checks the key at each index, forbids
   repeated sources and constructs the original map headers and key order.
   The [earlier envelope](../RE-009-node115-abci-typed-checkpoint/) keeps
   its twenty placeholder fixints as historical evidence. No placeholder
   is used as an opaque field here.
2. The [file reader](../RE-012-i11358-state-file-framing/) starts at
   0x422e674 after a successful buffer read. The interpreter follows
   0x3266520, 0x32caf70, Exchange 0x2fd7260 and Locus 0x332c430.
   It checks the buffer cursor, final stack, success tag 9, return pointer
   and 0x27a8-byte allocation at 0x422e6bb. The shared heap holds all
   backing collections from this one read.
3. The [restore path](../RE-009-node115-live-state-restore/) receives
   that box and heap at 0x3c2e860. The interpreter follows 0x434b9f0
   and 0x38c2690 with three distinct synthetic 2,064-byte records. Checks
   cover descriptor indices 26, 27, 28, sidecar write order, all three live
   offsets and the named HyperEVM field transfers. The checkpoint alone
   does not supply these records.
4. The compact writer at 0x5480950 takes the resulting 0x42c8-byte image.
   The expanded probe inserts 0xb70 bytes of 0xa5 at offset 0x7c0 before
   calling 0x5481900, following the [operand correspondence](../RE-009-node115-checkpoint-to-root-slots/).
   This is an explicit layout construction. No startup conversion is inferred.
   Both writers traverse the preserved heap. The replay requires identical
   targets, order, individual value bytes and entire output.

[controls.tsv](controls.tsv) records six unsuccessful parses and one
successful parse leaving a trailing byte. Both the verifier's restore
precondition and the strict Rust reader require full consumption.
The [Rust tests](../../../src/node115-abci/tests/named_checkpoint_typed.rs)
independently splice twenty values into each old envelope, compare both
complete files, discard the input allocation, edit owned values and regenerate
the other frame. They reject all proper prefixes of the populated file,
148 field substitutions of the wrong type and 105 encodings that would
change on write. The field packets document their additional controls.

## Scope and reproduction

The strict API accepts a canonical subset of the observed reader domains.
An unimplemented nested variant, a missing writer field, reordered keys or a
normalizing input may fail even when a native reader succeeds. The field
modules document narrower limits. The interpreter models the allocator,
selected libc calls, TLS and initial global state, error construction and
file, path and database boundaries. The core heap uses fixed addresses.
Successful synthetic reads do not establish authenticated file loading,
post-startup application, a production root, final linking or equivalence.
No progress gate changes.

From the repository root with the pinned artifact and the offline Rust
dependencies available, run the following.

```sh
p=research/work-items/RE-009-node115-abci-named-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
m=src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path "$m"
cargo +1.95.0 test --locked --offline --manifest-path "$m" --release
```

Use `--out work/named-replay` with the Python command for a separate set of
derived files. [offline.log](offline.log) contains the replay, Rust source and
field-manifest hashes, selected test output and suite totals. It also records
separate runs of the opt-in synthetic host test with LZ4 1.9.4 on PATH.
