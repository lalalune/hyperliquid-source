# RE-002 #3929 | thiserror and the #115 API error callback

Foundation / vendored-crates, Linux x86-64 hl-node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2dcdda41af4ee4f4c55ef76c163a98081b025f36`. The shared checkout moved to
`182798e7465d540736ff1f8a537a903de3e64e24` during analysis. The two window
files, referenced rebuild packets and vendored thiserror sources were unchanged
between those revisions. Addresses below are ELF VAs before load bias.
Only README.md, verify.py, offline.log and MANIFEST.sha256 belong to this packet.

## Which formatter does the reconstructed API message actually use?

The RE-011-i3922-api-error-message harness substitutes a dummy Display for
`mylib::Inner`. The wave2 placed image still has zero PC32 fields for the
callback, writer and literal in this arm. RE-008-node115-foundation-eth-api-error-display
separately rebuilt the 37-way formatter. The missing link is the specific
reference adapter and the argument it receives. Two distinct unwind records
cover adapters with the same behavior and GOT destination.

| Offset in 0x174c930 | Field VA | Resolved VA | Role |
| --- | --- | --- | --- |
| 245 | 0x174ca25 | 0x174c6e0 | reference adapter, FDE 0xccbbf8 |
| 257 | 0x174ca31 | 0x640eb50 | writer vtable |
| 264 | 0x174ca38 | 0x4401e1 | compact API error template |

The checker computes S + A - P with A = -4 in memory on the existing
RE-011-i3922-evm-rpc-relocations-wave2-115 image. Raw equality rises from
586/653 to 598/653. All 12 newly placed bytes agree. The adapter is an
observed caller binding. Its placement uses the caller xref and does not
independently predict linker order. The unique literal is searched in
.rodata using the harness text. The writer has a unique RELATIVE pair
(drop 0x174ded0, method at +24 to 0x1745760), size 24, alignment 8 and
a separate LEA at 0x1745e9c. These identify the table for this comparison.

## Static trace and control

* Byte tags below 37 select entry zero of the outer table. The zero test
  at 0x174c97d reaches 0x174ca13. The pair at rsp+40 contains the address
  of the saved input pointer at rsp+56 and the function at 0x174c6e0.
* The call at 0x174ca46 uses 0x64df6f0 to reach 0x1680500.
  Assuming successful prefix writing, the template's first 0xc0 argument
  uses index zero and stride 16. At 0x168065e..0x168066a the interpreter
  loads the pair's first word into RDI, sets RSI to the formatter and
  calls through the second word. The adapter dereferences RDI once,
  preserves RSI and tail-jumps via RELATIVE slot 0x64e2288 to 0x5bd7df0.
  Thus the inner tag is read from the original input at offset zero.
* Tags 3 and 15 provide further checks of the binding. Both advance RDI
  by 16, restore the 88-byte frame and tail-dispatch to distinct slots.
  This agrees with the rebuild's transparent pool and invalid-transaction
  arms and the single-field Display delegation in
  `src/node115-db/vendor/thiserror-impl-2.0.21/src/expand.rs`.
* Substituting 0x44dbf20 (FDE 0xec2a98) preserves the dereference, GOT
  destination and callee. Its PC32 fails at +245. Both nine-byte FDEs
  use the same CIE and have zero padding after the empty augmentation.
  This control tests placement beyond a callee or instruction-shape match.

## Scope and replay

`src/node115-db/vendor/thiserror-2.0.21/Cargo.toml` is MIT OR Apache-2.0
and pins thiserror-impl 2.0.21. Those paths support the independent
derive rebuild. The node contains zero literal thiserror strings.
Neither that absence nor this ABI establishes the target's macro use,
crate version or private source names. No new build or target execution.
The check hashes both sides of both registered bodies, recomputes byte
differences and allows only four bytes per recorded relocation for the
outside-field counts. The Display baseline is 1519/1763 raw with 70 fields.
No shared windows or gates changed. Fourteen caller fields remain in the
comparison mask. A next check would bind the sibling arm at 0x174c9e7.
The trace samples the default formatting path and two transparent cases,
without claiming all branches, unwind actions or whole-node equivalence.

Offline inspection used GNU objdump 2.47.20260726 (-d -Mintel with bounded
start/stop addresses). Replay used Python 3.12.14 and pyelftools 0.33.
From the repository root with work/ present, run

```sh
p=research/work-items/RE-002-node115-local23-thiserror-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
