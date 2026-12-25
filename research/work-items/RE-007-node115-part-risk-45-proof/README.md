# RE-007 #3916 — Predicting the #115 perp release operands from order entry

Worker part-risk-45, risk. Tested base `2c805381113feb492106d1a1f7125d14f4204835`.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Changes limited to this proof, verifier, captured output and manifest.

## Candidate for coordinator review

`node115-risk-user-pos-apply-4487db0` at 0x4487db0..0x4487f9a.
The registered [rest-order](../RE-007-node115-rest-order/README.md) release
object has 439/490 raw equal bytes. Its verifier checks destinations against
a per-function table. Here the separate 865-byte rest body at 0x44875a0
supplies the placement evidence. All 14 predictions agree, explaining 51
unequal and five coincidentally equal bytes in the fields. Together with
434 unchanged bytes this accounts for 490/490 under peer placement.
Raw equality stays 439/490. No new denominator, registry or gate changes.

## Evidence and assumptions

* The [original harness](../../../src/node115-risk-user-pos-apply/src/main.rs)
  remains a 553-byte attempt. Its single unit combines User hashing,
  IndexMap 2.7.1 lookup, VecDeque/BTreeMap position lookup, LazyLock fallback,
  oracle indexing and sink assembly. The extra ops and other callers shape
  inlining. Its XOR fallback and sink are stand-ins. It uses pinned Rayon
  1.10.0, rayon-core 1.12.1 and tikv-jemallocator 0.6.0. The registered
  successor separates account, map, meta and rest, with local limits and
  vendored allocator dependencies. We compile that successor unchanged and
  check both bodies against its source.hex. No copied target operands,
  rewritten instructions or execution of captured code.
* .eh_frame records and incoming indirect calls via .rela.dyn establish both
  extents and entry points. Capstone follows branch targets and fallthroughs
  to all 203 and 123 instructions respectively within the two extents.
  Calls are treated as returning where a following instruction exists.
  [offline.log](offline.log) records Rust hex, object RELA types (2 PC32,
  4 PLT32, 9 GOTPCREL), addends, peer instructions, helper FDEs, release
  branches and calls. The peer is itself 810/865 raw, with all 805 bytes
  outside its fields equal.
* For 13 release references the same object symbol index and relocation
  kind occur in rest. Recover the symbol or slot base from the peer's
  decoded destination less 4 and the signed ELF addend. Repeated references
  must agree, including state at static +120 versus the static itself.
  Compute each expected signed field as base + addend minus release field VA.
  Compare without modifying code. The release call at 0x4487f3c thereby
  resolves to 0x4483bb0 from the distinct call at 0x4487834.
* One explicit semantic association joins two distinct source Locations.
  Both reference src/rest.rs through R_X86_64_64, at 145:16 and 120:27,
  for the mark read indexed by asset modulo 10000 immediately associated
  with panic_bounds_check. We infer both map to the same target Location.
  Peer 0x44878f4 resolves to 0x648ba20 whose relative pointer and payload
  decode to l1/src/clearinghouse/oracle/oracle.rs:433:18. The predicted
  displacement agrees at release +0x1e0 on the jae path from 0x4487ecf.
  This is a placement assumption, with no source path identity claim.
* Both 24-byte CIEs match the shared target CIE. The FDE headers use
  target record placement, CIE distance and function PC. Range, augmentation
  and CFI match after dropping four trailing DW_CFA_nop bytes from the
  84-byte release record. Rest needs no padding adjustment. No whole
  unwind-section or linker reproduction claim.
* Controls corrupt the first opcode and each of 14 individual fields in
  memory after digest verification. A separate wrong-peer control substitutes
  the leverage helper for the index update in the decoded peer references.
  Helper names are inferred. Their internals, especially the 2239-byte index
  update and the harness's stub account lookup, remain outside this comparison.

## Offline replay from repository root

Use Rust 1.95.0 x86_64-unknown-linux-gnu, Python with Capstone and pyelftools.
The verifier invokes the release build with RUSTFLAGS="-C save-temps",
two jobs, locked and offline. Use an empty work/r45 for a fresh build.
Compiler-generated anonymous labels may depend on the build environment.

```sh
p=research/work-items/RE-007-node115-part-risk-45-proof
make doctor
make verify
cargo +1.95.0 test --release --offline --locked --manifest-path research/work-items/RE-007-node115-rest-order/harness/Cargo.toml --target-dir work/r45 -j2
python3 "$p/verify.py" >work/r45-replay.log
diff -u "$p/offline.log" work/r45-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[checks.log](checks.log) preserves selected output. Doctor passed.
Baseline make verify exited 2 on a packet digest for
src/node115-agent-erase-state/nonce.rs. The four isolated tests
passed, including missing position and bounds. Full suite deferred to integration.
