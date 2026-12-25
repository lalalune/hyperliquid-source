# RE-005 #3912 | Action wire numeric reads | part-action-wire-04

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Independent Rust,
no reference source. All addresses are ELF virtual addresses.

## Question and change

How much input does the opaque any call consume for ca..d3 before a visitor
can return? The dependency-free crate's lib.rs and adversarial_115.rs cover
the outer reader. The 7,925 saved rows from RE-010-action-msgpack-struct-any-115
stop at supplied callee results. For ca alone with an Ok knob that yields Ok
at position 1. The new numeric.rs entry point returns data EOF at position 1
instead, and exposes the exact visitor argument on success. It preserves the
old API for the saved rows. tests/numeric.rs exercises both marker sources,
short prefixes, exact and trailing input, and the other 246 markers.

## Static observations

The seed catalogue has no address candidates. The verifier decodes .eh_frame
again and checks full instruction coverage of the four selected FDE ranges.
See offline.log for bytes, table destinations and call edges. At +0xa9 in
each 2264-byte reader the ca..d3 arms converge on a RIP-relative call via
0x64e4198. Its RELATIVE relocation points to 0x3475c70..0x3476083 (1043 bytes).
The helper indexes signed offsets at 0x78aadc with tag minus 0xc0.
The guards test for one byte or compare against 2, 4 or 8. Full reads
advance the pointer at +16, reduce the count at +24 and use rol dx,8 or
bswap for multibyte arguments. ca/cb transfer bits into xmm0.
Short multibyte paths add the remaining count to the pointer and clear
the count. Empty one-byte paths branch directly to 0x3475f3b. The error
stores 1 at +8 and 0x64622f0 at +16. That descriptor references the
27 bytes "failed to fill whole buffer" at 0x7930c4.

## Interpretation and limits

MessagePack tag semantics supply signedness and visitor names. The static
comparison derives widths, branch destinations and register classes from
disassembly and checks selected cursor operations. It models big-endian
values and the error layout from those observations. It neither executes
the node nor proves compiler identity. The visitor result remains supplied.
The helper is a shared callee candidate for coordinator review, with zero
new exact byte windows claimed. Next trace the downstream visitor bodies
to determine their output representation. Other scalar tags remain opaque.

## Evidence

Change types: non-ui
Test results: Linux AMD64, commands below, 9 Rust tests passed. make doctor
and make verify passed on the initial checkout. Boat's upstream update
failed on missing LFS object 20c23ae5 for unrelated owners.tsv.gz. Existing
unrelated working changes excluded. No full suite or gate update.
Proof of change: 992 comparisons with zero mismatches including 672 short
reads (repeated prefixes across four payload patterns), both peek modes
and both visitor results. Swapping ca/cb offsets in a private copy changes
the four-byte ca case to a short read, contradicting the Rust result.
Runtime logs: offline.log contains the compact static comparison and tool
versions. tests.log preserves Cargo test result lines.

Run from repository root with Capstone x86-64 detail enabled by verify.py.
The verifier compiles only the assigned library and local probe using rustc
1.95.0 edition 2021 in a temporary work directory.

```sh
p=research/work-items/RE-005-node115-part-action-wire-04-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-action-any-reader/Cargo.toml -- --test-threads=1
python3 "$p/verify.py" >work/aw04-replay.log
diff -u "$p/offline.log" work/aw04-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
