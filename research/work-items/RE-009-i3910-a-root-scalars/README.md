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

The three visitors contribute 512 storage bytes and the 432-byte
fallback is attributed to rust-std. All four are relocation-qualified.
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
python3 -B "$p/verify_scalars.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
python3 tools/byte_window_overlaps.py
```
