# RE-004 #3928 · Which tree does the transient signer map drop?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `3a2ab957b183a2955a8848616ff36a956d078d9c`. Static layout evidence only.

## Observation

The [vote comparison](../RE-001-node115-staking-l1-vote/) reports a different
845-byte tree callee. `original.log` preserves its relevant lines verbatim.
The foundation window `node115-strict-lower-l1map-36cf7f0` uses a representative
16+16 map and leaves its tree callee unverified. The following caller-specific
evidence distinguishes that representative from the signer map.

All addresses are ELF VAs. The replay checks the actual FDE PC and extent at
each of the three record offsets in `offline.log`. At 0x3691958 the output
pointer is rsp+0x60. The indirect call at 0x369196d resolves through the
relative relocation at 0x64e8d08 to 0x4224b30 (staking weight boost).
The tag check at 0x36919f2 branches to compact search at 0x3691bf7.
The tree traversal uses key base +0x60, comparison width 20, count +0x13e
and child array +0x140. The compact free scales capacity by 32.

The direct cleanup at 0x3691b33 passes rsp+0x68 to 0x392cc20.
Both 0x3691ee2 and 0x369205b pass rsp+0x60 to 0x36cf7f0. Its tree arm
adds eight and tail-jumps to **the same 0x392cc20**. This connects the
inlined and outlined cleanup paths to one tree layout.

## Rust comparison and inference

The probe takes the address of Rust drop glue for a transparent 20-byte key
and u64 value. It uses the prior MIT allocator module after a digest check.
Plain -O emits 155 bytes. With the experimental LLVM inlining threshold 600,
two builds give identical 845-byte bodies. The 16+16 control has the same
compact stride but emits 849 bytes and changes count/child offsets to
0x16a/0x170. The 20+8 layout fits both traversal and cleanup. Original type
names, signedness and unique source identity remain open.

The earlier [sysroot census](../RE-002-node115-sysroot-residual-census/census.json)
at record 1462 already uses a wrapped 20-byte key and u64 value with
821/821 nonrelocation bytes equal. The placed node115-rsc-392cc20 row
matches all 845 bytes. The vote harness also models that layout.
The new evidence ties direct and outlined cleanup to that tree callee.
Only the additional transparent-key candidate below remains unmatched.
803/845 bytes equal raw, 803/821 outside six four-byte object relocations.
All 18 remaining differences are three reversed instruction pairs at +0x43,
+0x10e and +0x1f4. No reordering mask. The two mov pairs write disjoint
registers. The two zeroing xors write disjoint registers and the following
cmp replaces their flags. This diagnosis applies only to this probe.
Each of 821 one-bit perturbations outside the fields is rejected.

The log checks all six destinations including four allocator references,
unwrap_failed and the complete 24-byte location plus its relocated 95-byte
path (btree/navigate.rs line 600 column 48). External names follow catalogue
entries node115-native-w3-tls-0320 and node115-std-1680c10. Callee bodies,
unwind equivalence, vtables, runtime behavior and whole-ELF identity remain
outside this comparison. The vote packet's compact search trampoline and
other mismatches remain open. Next compare the same type under the vote
harness's ThinLTO scheduling. No gate or registry change.

## Reproduce

From repository root with rustc 1.95.0 on PATH, Linux x86-64 std installed,
Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33. Tested on arm64 macOS.
Temporary objects only. No linking or execution of Rust or captured code.

```sh
D=research/work-items/RE-004-i3928-115-3691520
(cd "$D" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$D/replay.py" | diff -u "$D/offline.log" -
```
