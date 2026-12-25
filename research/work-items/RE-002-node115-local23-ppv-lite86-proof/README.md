# RE-002 #3929 · ppv-lite86 dispatch unwind at the rand_chacha consumer

Vendored crates, Linux x86-64 node #115. Base revision
`60f37a3dbb139b1a97a439870818732b3143ad35`. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Finding

All four out-of-line cache misses in the refill dispatcher reestablish
a canonical frame address (CFA) of RSP+208 in unwind metadata immediately
after a linear predecessor with CFA RSP+8. Each miss is entered by a branch
with the frame still allocated. The last miss changes the argument save
registers. This extends the [GOT map](../RE-002-node115-rust-chacha-dispatch-bindings/README.md)
and [draw caller](../RE-001-node115-thread-rng-draw-u32/README.md) with a
check across their frame boundary.

On the draw fallthrough at 0x5a70e9d, RDI = R14+0x120, ESI = 6 and
RDX = R14+0x10. RELATIVE slot 0x64e0980 selects 0x5bba800.
The dispatcher loads RBX via 0x64dfa60 (RELATIVE 0x6500098). On zero
it saves those three arguments across a call through 0x64dfa68
(RELATIVE 0x5cadd50), restores them and tests the returned value.
The log lists miss entry, call PC and bytes, saves in argument order,
tail PC, destination and destination FDE. The first three misses use
R15/EBP/R14 and retain RBX for the next cache read. The last uses
R14/EBP/RBX. Its negative feature result reaches the inline baseline
at 0x5bba86e without another cache read.

The verifier checks seven header-to-FDE mappings and decodes the actual
.eh_frame records. For FDE 0xfd7aa8 covering [0x5bba800,0x5bbb030),
four pushes and 168 local bytes give 8+32+168 = 208. At each call the
return PC, RBP, R15, R14 and RBX rules point to CFA minus 8, 16, 24,
32 and 40 respectively. These slots describe the incoming registers.
The live argument copies rely on SysV callee preservation. From helper
entry RSP, the dispatcher's caller return PC is at +208 and the draw
frame's CFA at +248 (8+208+32). All 35 row PCs and CFA offsets agree
with the prologue, baseline return, four miss entries and four tail
epilogues. Each tail transfers with CFA RSP+8 to a separate FDE with
the same entry rule. This checks stack offsets, without assuming register
rules disappear after pops or that any particular CPU takes a path.

## Attribution and limits

The MIT OR Apache-2.0 candidate at
`src/net-utils/vendor/ppv-lite86-0.2.21/Cargo.toml` supplies
`src/x86_64/mod.rs` lines 251–295. The std dispatch macro's order
matches the four tests (bits 15, 14, 10, 9) and baseline. The sibling
rand_chacha-0.3.1/src/guts.rs lines 171–175 supply the inferred
state, double-round count and output roles. The verifier pins both
source files and compares the 2,096-byte dispatcher against the prior
vendor-census build at bodies.bin offset 72019. Both body hashes and
all 38 differing byte offsets are in offline.log. Zeroing twelve
four-byte fields (five GOT displacements, three data references and
four tail displacements) leaves 2,048 unmasked bytes equal. The three
data destinations are outside this proof.

This supports a compatible expansion. The reference body has multiple
build matches. Exact target ppv-lite86 version, fork, feature graph,
compiler settings and runtime dispatch remain unresolved. No target
execution, new build, additional byte credit or gate change.

## Replay

Run from the repository root with Python 3.12.14, pyelftools 0.33
and Capstone 5.0.7 as tested. The script uses the pinned checkout's
existing vendor-census body and reads the ELF directly.

```sh
p=research/work-items/RE-002-node115-local23-ppv-lite86-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The in-memory control flips 0xd0 to 0xd8 at 0xfd7b1d in the last
DW_CFA_def_cfa_offset operand. Re-decoding changes 208 to 216 and
fails specifically at 0x5bbaffd with unchanged instructions and GOT.
