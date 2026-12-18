# RE-001 #3906 · JSON enum keys at 0x430a870 and 0x430a5e0

Foundation, vendored Serde and serde_json. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 69bba5c980. Can the zero-variant key model predict the
out-of-line JSON reader shared by both empty-key visitors? How does
that path compare with the two-variant oracle key?

## Observations

The complete ELF VA FDE [0x430a870, 0x430a994) is called at
0x37520b9 from 0x3752080 and 0x37551a9 from 0x3755170. The pair
reader 0x3f5fe30 also calls it at 0x3f5ff4d. See the
[visitor evidence](../RE-001-node115-foundation-json-no-voter)
for the 72- and 12-byte row strides. Both map visitors use the
return as an error.

The reader tests end of input, skips bytes 9, 10, 13 and 32
(mask 0x100002600), and distinguishes a quote from an opening
brace. The quote path calls 0x3fb6840 and the brace path calls
0x3f7e790. End of input passes error code 5 to 0x3ef1a90.
Depth restoration checks bytes +72 and +73 of the deserializer.
The landing pad at 0x430a979 takes the address of the pending
error at rsp+8 and calls 0x42327b0 before resuming unwind.

The JSON map visitor at 0x375b050 calls [0x430a5e0, 0x430a86d)
at 0x375b102. In this reader, the string and object paths call
0x3fb9070 and 0x3f7bb00. The object path also calls 0x3fd2750
at 0x430a703 and 0x430a72b. Its two error constructors are
0x3ef1a90 and 0x3ef3450.

## Inference and checks

The [Rust model](keys.rs) derives Deserialize on a zero-variant
enum. JSON strings and arrays keep scalar and sequence consumers
reachable. Retaining the error and result drop functions changes
the 285-byte control to a 292-byte match. This is a code generation
probe. The type name and original compilation context are uncertain.
The counted code is the serde_json enum dispatch instantiated by
the derive. The neighboring two-variant scalar model misses
0x430a5e0 at 656 vs 653 bytes (641 without retained drops).

[The scalar build](scalar.sh) keeps these cleanup types reachable
in the existing MIT RE-001-foundation-oracle-scalar model instead.
With four codegen units, the serde_json deserialize_enum instance for
ReferenceOracleScalar matches 593/653 raw and 593/593 outside 15 fields.
The eight-unit control produces 638 bytes. The two variant readers
qualify at 285/331 and 404/442 raw. The unit variant visitor matches
271/298 raw and qualifies. The error drop at 0x42327b0 has equal length
but only 82/103 raw. At +44 the probe loads the word at rbx+8
(48 8b 7b 08) and the target passes its address (48 8d 7b 08)
to 0x4232440 at 0x42327e0. Byte +45 is the only difference outside
relocations. The [I/O cleanup packet](../RE-002-node115-json-io-cleanups-link)
already matched this target using a different compiler object.
This probe's failure concerns its own code generation. The error constructor
at 0x3ef3450 spans 207 vs 71 bytes.

Two fresh builds of each probe share the locked dependencies.
The zero-variant reader has 244/292 raw and 244/244 outside 12 fields.
Both comparisons use actual four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. Zero raw-identical readers. Both registered empty-key
variant readers qualify in this build, 259/296 and 261/290 raw,
without new credit. The referenced peek_error is 207 vs 102 and
the error drop is 229 vs 103. The read.rs Location at 0x6484240
has target line 570 versus compiled 597, both column 9. Both de.rs
references point to 0x6484f40 and agree on line 1882, column 17.
Only path suffixes are compared. These data differences remain open.

[Raw output](offline.log) and [records](census.json) preserve
destinations, symbol names, body hashes and exception bytes. The
checker validates GOT targets, the unwind import, LSDA, CIE and FDE
outside personality, CIE distance, PC and LSDA references. It rejects
an opcode flip and one-byte shift. Each changed displacement passes
the byte mask but fails destination checking. Full helper closure,
vtables and linked placement remain open. No gate change. Next try to reproduce
the 103-byte drop with the same key decoder build.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 with assertions, Capstone 5, pyelftools and GNU c++filt.
Use fresh outputs. The first two build commands are shared with
[the Content probe](../RE-001-node115-foundation-oracle-content-entries).
Only static comparison runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-enum-keys
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows29
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows29/Cargo.toml --target-dir work/rows29a
for i in first second control; do bash "$p/build.sh" "work/keys29-$i" work/rows29a "$i"; done
for i in first second; do bash "$p/scalar.sh" "work/enumsc29-$i" work/rows29a 4; done
bash "$p/scalar.sh" work/enumsc29-control work/rows29a 8
python3 -B "$p/compare.py" work/keys29-{first,second,control} work/enumsc29-{first,second,control} >work/keycmp29.log
cmp "$p/offline.log" work/keycmp29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
