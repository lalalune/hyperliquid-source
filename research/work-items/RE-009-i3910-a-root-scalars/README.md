# RE-009 / Issue #3910 — scalar writes to storage snapshot roots

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 55710c1d70090f32f07ae1040f0c28e1297a34e4. Static observation and
local compilation only. Neither captured executable was run.

## Which bytes reach a buffered leaf?

The [+24 dispatch bindings](../RE-009-i3910-a-root-dispatch/records.json)
select these three visitors across nine slots. The
[previous qword observations](../RE-009-node115-root-qword-child/README.md)
and [buffer study](../RE-009-node115-root-buffer-fallback/README.md)
describe the branch and update edges. This packet compiles the complete
visitors and fallback including the diagnostic and unwind branches.

| #115 FDE start | Root slots | Input | Bytes | Raw equal | Equal outside link fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x1419900 | 12, 25 | binary64 bits | 172 | 145 | 140/140 |
| 0x14199b0 | 17, 24, 55 | qword | 169 | 142 | 137/137 |
| 0x1419d40 | 23, 38, 46, 50 | single byte | 171 | 144 | 139/139 |
| 0x141adb0 | shared write fallback | variable | 432 | 372 | 372/372 |

Each visitor tests for the signed minimum tag, returning 0 for children.
A leaf with more free space than the input width takes the inline copy.
Equality reaches the fallback via GOT 0x64df4a8. Little-endian input is
unchanged, including the sign of zero. The double visitor loads with
movsd. The inferred Rust types specify the bit widths and do not establish
the field names, integer signedness or valid checkpoint values.

The write error path formats std::io::Error via 0x64df4b0 and emits the
diagnostic via 0x64df4b8 before returning success (4). The complete
format bytes at 0x44a79d, including the newline and terminator, match.
See [error slots](../RE-005-node115-extended-error-slots/README.md) and
[stdio routing](../RE-002-node115-stdio-capture-routing-source/README.md).
The compiled error destructor independently agrees with 0x141ab00 outside
five relocations. That FDE was already registered and is excluded here.

## Accounting and controls

The three visitors span 512 bytes now registered by ABCI. The storage
shard retains the 432-byte rust-std fallback. All four are relocation-qualified.
[records.json](records.json) retains raw differences, the 39 four-byte
fields from the independent linked ELF, and each target operand, GOT
pointee, import or data value. The fallback includes the two BLAKE3 update
calls, memcpy, memmove, the WriteZero string and error kind, both source
locations, three slice checks, BufGuard cleanup and unwind paths. CFI
instructions excluding terminal zero padding and LSDA through the type
table base agree. No SIMD, constructor, vtable, complete launcher or
whole-node identity is claimed. No milestone changes.

An initial single-crate build used direct calls to the cold writer and
gave 171, 168 and 170 bytes respectively. It is excluded. The library
build exposes a stream write on the same buffered BLAKE3 sink, allowing
the probe to share the writer across the crate boundary. No operand is
placed or copied from the target. [rebuilt.hex](rebuilt.hex) contains
the original linked Rust excerpts. Absolute checkout paths can change
Cargo symbol hashes and linked addresses. The verifier checks the pinned
archive and the fresh build separately against the node, including
the source relocations of the fresh build and all target destinations.

## Which probe owns the three visitors?

At fb4f397ddf1f5141c760ade4036d4f99407dc2b3 the original verifier still
expected the four historical windows and stopped with `ValueError: shard`.
The test skipped ranges with any other registration of the same extent
and target hash. It did not check the new source or the owner.
Both tracker packets pin the original verifier as an input. Its digest
is preserved. Use [replay_owners.py](replay_owners.py) for the current
registry. It calls the original Rust build and comparison routines.

[ABCI root writers](../RE-009-node115-abci-low-root-writers/records.json)
and the storage archive contain distinct Rust excerpts for each of these
#115 ELF virtual addresses. The [offline replay](owner-replay.log) checks
the sole owner, source slice, relocation pointer, target FDE and body
hash, then decodes all 24 four-byte operands in the ABCI bodies and the
node. Each has the same offset, kind and target as the storage probe.
The independently rebuilt ABCI verifier also checks compiled symbols,
GOT destinations, imports and the diagnostic literal.

The [second ABCI placement](../RE-009-i3910-scalar36/) resolves the
15 remaining fields of these three rows. Their intermediate sources
match 468/512 positions and the current ones match all 512. The owner
replay walks both prior candidates, retains the 24 original operand
checks, verifies the partially placed bytes and checks every final
slice against the pinned node. The record indices and incoming pointer
counts below continue to refer to the original compiler probes.

The Linux rebuild can differ at link time. The replay compares fresh
and archived excerpts field by field and rejects a difference outside
those fields or a change of target, offset, symbol or kind. One run
changed bytes 120, 117–118 and 117 in the three visitors respectively,
all within references to `0x44a79d`. The other two bodies, 432 and 206
bytes, retained their archived bytes.

| #115 start | ABCI record | Incoming RELATIVE pointers | Raw equal between probes | Equal outside operands |
| --- | ---: | ---: | ---: | ---: |
| 0x1419900 | 15 | 12 | 160/172 | 140/140 |
| 0x14199b0 | 7 | 36 | 157/169 | 137/137 |
| 0x1419d40 | 1 | 17 | 154/171 | 139/139 |

All 41 differing bytes between the archived probes lie in the resolved
fields. The 65 incoming pointers include other tables beyond the nine
known root slots. No new window or milestone is claimed. The next question
is which additional descriptors use the same writers and what values
they encode.

## Reproduce offline

Use rustc 1.95.0, edition 2021, ThinLTO, opt-level 3, 16 codegen units,
checked overflow and vendored tikv-jemallocator 0.6.0. Python 3.12 reads
the ELF using the prior root-release and vector verifiers. See the
[offline log](offline.log) for the rebuild and test summaries. Corruption
controls change every byte in each of the five comparisons and separately
alter GOT destinations, the error strings and source locations.

```sh
p=research/work-items/RE-009-i3910-a-root-scalars
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME=$PWD/work/storage-a/empty CARGO_TARGET_DIR=$PWD/work/storage-a/build
for c in src/node115-db "$p"; do
  cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" -j4 -- --test-threads=1
done
python3 -B research/work-items/RE-009-node115-abci-low-root-writers/verify.py
python3 -B "$p/replay_owners.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
python3 tools/byte_window_overlaps.py
```
