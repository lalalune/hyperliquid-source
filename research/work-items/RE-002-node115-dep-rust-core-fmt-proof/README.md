# RE-002 #3929 · Predicting the usize Debug method in node #115

Foundation dependency rust-core / fmt. Linux AMD64, base
`1ea8993f74015a72e62f4db038bac89fd5754044`. Static target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Candidate for the coordinator is the existing `node115-std-5ca9340`
window [0x5ca9340, 0x5ca94d6). The catalogue reports 387/406 equal
bytes with 20 relocation bytes. The prediction matches 406/406 with
zero masks, gaining 19 raw matches and no new extent. The linked bytes
are available as `linked` in verify.py. The earlier sysroot-call-link
report deferred this ID. The std-table-link report used its uppercase
table reference as evidence. Here the entire method is held out from
address selection. Do not count both directions as independent evidence.

* The vendor inventory only observes embedded vendor and fork paths.
  Neither directory list names core or rust-core. The build provenance
  rustc fact agrees with ELF .comment and the embedded core/fmt path
  carries commit 59807616e1fa2540724bfbac14d7976d7e4a3860. LLD reports
  22.1.2. The log pins rust-src num.rs and the published 1.95.0
  x86_64-unknown-linux-gnu libcore archive (Rust MIT OR Apache-2.0).
  The std-census rows supply section names and original hashes.
* Read the three actual PC-relative FDE ranges from .eh_frame and
  cross-check the index. At 0x1688d50 the u32 Debug section agrees at
  all 384 fixed bytes. Decode its five references and require identical
  symbol indices, relocation types and addends in the same archive member
  for usize. Verify all 234 literal bytes against their source objects.
  Apply signed S+A-P using the slot address for GOTPCREL. The unique
  relative fixup at 0x64dfa00 targets Formatter::pad_integral at
  0x167e9d0. Its 1,237 fixed bytes agree. Its seven fields remain
  outside this comparison.
* The incoming .data.rel.ro table at 0x64c3ef0 matches the source
  32-byte layout with null drop, size 8, alignment 8. The source
  R_X86_64_64 method reference at +24 corresponds to the ELF
  R_X86_64_RELATIVE addend 0x5ca9340. The static CFG reaches all 106
  instructions. Lower and upper hex branches go to 0x5ca944f and
  0x5ca947c. The decimal path uses digit pairs. All share the indirect
  call at 0x5ca94c9. Flipping a flag opcode or the GOT displacement
  independently fails the unmasked comparison.
* The independently authored dispatch.rs builds twice identically.
  Both 35-byte wrappers test the two flags in num.rs impl_Debug order
  but tail-dispatch to three separate methods. They fail to reproduce
  the 406/404-byte inlined bodies. The exact comparison uses the
  published object. This supports stock code at this site. It cannot
  exclude a local fork elsewhere or establish original build flags,
  private callers, runtime behavior or whole-node identity.

## Reproduce

From repository root with work/index/node-115-fde.tsv present, Python
3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar 2.42 and rustc +1.95.0
including rust-src. The verifier invokes rustc with --crate-type lib
--emit=obj -O in temporary storage under work/. No captured code runs.

```sh
P=research/work-items/RE-002-node115-dep-rust-core-fmt-proof
python3 "$P/verify.py" >work/fmt-replay.log
diff -u "$P/offline.log" work/fmt-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

No registry or gate change. Next question is which retained native
caller supplies this vtable to the formatter.
