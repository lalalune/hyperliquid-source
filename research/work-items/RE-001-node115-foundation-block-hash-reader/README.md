# RE-001 #3906 · How does the block hash reader handle a 33rd element?

Foundation, Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 48b150918c. Static analysis of two vendored dependency
instances. All addresses are ELF VAs. No gate change or first-party credit.

## Evidence

The [block_hashes visitor](../RE-001-node115-foundation-json-block-hashes/README.md)
at [0x3752ce0,0x3753017) calls the value reader at 0x3752e4d.
The reader's 0x3d412f5 call reaches the sequence visitor. Both xrefs are
decoded from the signed call displacement in offline.log.

| Range | FDE | Raw equal | Equal outside fields | LSDA |
| --- | --- | ---: | ---: | --- |
| [0x3d411c0,0x3d4185c) | 0x125a9c4 | 1554/1692 | 1536/1536 | 80 bytes at 0x304b00 |
| [0x3d44b70,0x3d44cb4) | 0x125ac88 | 291/324 | 284/284 | 20 bytes at 0x304cb0 |

The second body loops until the comparison with 32 at 0x3d44be0.
Lookahead at 0x3d44ba6 and the byte read at 0x3d44bc8 forward errors
to 0x3d44c3d. Early exhaustion instead passes the loop index to the
length error at 0x3d44c8b. After 32 bytes there is one more lookahead
and possibly a read. A successful extra byte reaches 0x3d44c92, which
sets 33 and jumps to that same length error. Exhaustion takes the
successful copy at 0x3d44c63. An error during that extra probe takes
the drop path at 0x3d44c13 and then the copy.

This distinction matches the conditional on Ok(Some(_)) in the
[licensed FixedBytes visitor](../../../src/node115-db/vendor/alloy-primitives-1.7.3/src/bits/serde.rs).
It does not imply that malformed JSON is accepted. The caller still
invokes end_seq at 0x3d41321. The string path calls parse_str via
0x64e08f8, then visit_str at 0x3d477c0 or visit_borrowed_str at
0x3d3c500. These names are inferred from the compiled instances.

The second extent was registered from another published-crate build in the
meantime ([RE-002-node115-vendored-p16-fixedbytes-seq](../RE-002-node115-vendored-p16-fixedbytes-seq/)).
That window stays. This packet registers [0x3d411c0,0x3d4185c) only and keeps
its comparison of the visitor as a second, independent build.

## Implementation and comparison

read.rs retains a JSON StrRead consumer of FixedBytes<32>, u8 decoding,
vector readers and the std::io::Error drop function. The locked writer
model supplies unmodified alloy-primitives 1.7.3 and serde_json 1.0.154.
The independent row model supplies tikv-jemallocator. The harness is
compiled only. With two consumer codegen units, removing the IO drop
reference shrinks the reader to 1556 and the visitor to 236 bytes.
The build settings reproduce these two bodies, not the original crate graph.

Two fresh consumer builds have identical function bytes, relocations and
comparison records. census.json retains the raw difference offsets, hashes,
all 49 four-byte PC32, PLT32 or GOTPCREL fields, resolved destinations,
GOT slots, CFI and LSDA bytes. bodies.bin concatenates the unlinked
functions. Both CFI programs and both exception tables agree. No field
outside object relocations is masked. Placement uses the observed target
operands to check repeated symbol consistency. The checker rejects
shifted starts, truncation, opcode changes and each omitted field. A
one-bit change in each displacement passes masking and changes its
resolved destination.

All 33 relative dispatch entries at 0x7bc718 agree with object labels,
covering six destinations. The Expected vtable at 0x6479948 has size zero,
alignment one and formatter 0x3d527f0. The de.rs panic locations have
matching line and column. The read.rs location at 0x6479d30 differs
between target 570:9 and build 597:9. Source path lengths differ too.

The local build qualifies 9/18 outer and 1/5 inner helper comparisons.
This includes the sequence visitor itself on the outer side. Distinct
nonlocal destinations are checked separately in peers.py. On the
reference registry all 20 other ordinary callees and the vtable method
have full comparisons, 16 raw and five qualified. These use separate
builds and receive no new credit. The PLT unwind import, recursive
binding, CIE/personality and complete executable layout remain open.
Next isolate the read.rs line shift against the compiled parse_str
and end_seq helpers.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), release ThinLTO, overflow
checks, v0 consumer symbols, Python 3.12.3 with assertions, Capstone
5.0.7 and pyelftools 0.33. From the repository root with fresh paths
and cached locked dependencies, run the following commands.

~~~bash
p=research/work-items/RE-001-node115-foundation-block-hash-reader
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
bash "$base/build.sh" work/deps89a
bash "$p/deps.sh" work/dep90b
for i in a b; do bash "$p/build.sh" work/dep90b work/hash90$i work/deps89a; done
bash "$p/build.sh" work/dep90b work/hash90c work/deps89a control
python3 -B "$p/rebuild.py" work/hash90{a,b,c} >work/replay90.log
cmp "$p/offline.log" work/replay90.log
python3 -B "$p/peers.py" >work/peers90.log
cmp "$p/peers.log" work/peers90.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Initial capture adds --write to rebuild.py. Registration uses the same
census.py with --register in place of --verify, then removes the 0x3d44b70
row again, followed by make catalogue.
peers.log is a registry snapshot and may change if peer candidates move.
