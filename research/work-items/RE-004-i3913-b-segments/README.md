# RE-004-i3913-b-segments — compact segmented volume fold

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3913, fees-b. Base b57454c63c. MIT. All addresses are ELF VAs.

## Evidence

The [previous comparison](../RE-004-node115-whole-fees-proof/README.md)
used unresolved external Rust symbols and an opaque map handle. The new
`src/node115-fees/segments` implementation adapts that packet's MIT
fold to the actual `node115_fees::volume_fold` compact map projection.
It uses the crate's seeded addition, including overflow reporting. The
linked Rust build has no unsafe extern declarations in the reconstruction.
Only the compact caller is registered.

[records.json](records.json) binds the .eh_frame interval
`0x5ab7f60..0x5ab80cb` and three upper E8 references, including the
zero-seed tag-four path at 0x560f1f8. The leading tag comparison at
0x5ab7f7a skips 2 and the comparison at 0x5ab7f88 selects 1.
The range tag at +0 skips all ranges for 2. The middle test at
0x5ab8054 uses the low dword. The two loops advance by 64 bytes and
copy the 20-byte key from +24. The nested options and iterators are a
Rust interpretation of valid inputs. Pointer corruption is outside this model.

The compiler emits four PLT32 calls with addend -4. The three
`accumulate_compact` calls at field offsets 84, 221 and 335 resolve in
the target to the [compact single-key helper](../RE-004-node115-volume-folds/README.md)
at 0x561dba0. Offset 261 calls the [compact batch](../RE-004-node115-user-slice-volume/README.md)
at 0x543e100. The verifier checks those previously identified target
helper extents and hashes. Both use the +0x7c8 perp pointer. No data,
GOT or vtable references occur in the caller.

## Implementation and comparison

A normal PIC build produced a 377-byte candidate with indirect calls.
Using `-Crelocation-model=static` across the build produces the four
direct calls and a 363-byte post-ThinLTO STT_FUNC. The build uses
Rust 1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO,
tikv-jemallocator 0.6.0 and vendored path patches.
[source.hex](source.hex) is an untouched object extract. 347/363 bytes
are raw-equal and all 347 positions outside the four fields agree.
The 363-byte extended twin 0x5ab80d0 also passes the mask. Its
destinations 0x56195a0 and 0x543dc50 differ, so it receives no credit.

The helper implementations themselves remain outside the comparison.
In this build the seeded single-key function is 604 bytes versus 663
and the batch is an 81-byte loop using the seeded helper versus a
1,188-byte target with an inlined lookup. The lookup implementations,
transitive references, other layouts and whole-component denominator
remain open. No identity gate change. The next question is whether
the compact single-key helper can retain its earlier shape in this link.

## Reproduce

From the root with Python 3.12, pyelftools 0.33 and Rust 1.95.0.
The [offline log](offline.log) records the two empty-cache builds, the
Rust layout and behavior tests and Python controls. The verifier changes
one bit at each target byte and rejects all 363 changes. Tests also
reject the extended twin, a mismatched symbol and a shortened body.

```sh
p=research/work-items/RE-004-i3913-b-segments
objdump -d -Mintel --start-address=0x5ab7f60 --stop-address=0x5ab823b artifacts/node/115/hl-node
python3 -B "$p/verify.py" --build
python3 -B "$p/verify.py"
CARGO_TARGET_DIR=work/test-bucket cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/segments/Cargo.toml
python3 -B -m unittest tests/test_fees_i3913_b_segments_115.py
python3 tools/byte_window_overlaps.py
sha256sum -c "$p/MANIFEST.sha256"
```
