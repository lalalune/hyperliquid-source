# RE-002 #3929 · crypto-common at the SHA-256 precompile callback

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment baseline `6670d3d45ec602add82c776f12ab49f3c804f210`.
Shared checkout observed at `eae3a54f926bf4c525bf891cf5158a492a9f41d3`
with no changes from baseline in the source directories used by the build.
Scope is vendored-crates. Only this packet's probe, verifier, log, README and
manifest are submitted.

## Result

A typed Rust probe reproduces the full callback at [0x5bed690, 0x5bed950)
and its unwind record. Earlier work in
`research/work-items/evm-ripemd160-precompile-115` identified the table and
tested hash behavior. `research/work-items/RE-002-node115-sha2-dispatch-link`
placed the earlier pair of source locations for a different finalizer.
This comparison binds the **later** pair to the callback using compiled
object relocations and identifies the corresponding source-generated CFI.

* RELATIVE slot 0x64bff80 selects the entry. The FDE at 0xfdad40 gives
  the same start and a 704-byte range. The next slot selects 0x5bed950.
* The probe requires crypto_common::Block<Sha256> to occupy 64 bytes
  and returns crypto_common::Output<Sha256> directly from Digest::digest.
  In the matched code RDI is saved in RBX, RDX supplies the input pointer
  and RCX its length. At 0x5bed70e and 0x5bed712 the remainder mask is
  63 and the count shift is 6. At 0x5bed919 and 0x5bed91d two 16-byte
  stores fill the result and RAX receives RBX. The unused receiver is
  an ABI hypothesis. Its original Rust type is unknown.
* The unique compiled 32-byte initial state is at 0x457ae0. Three
  compress256 references use slot 0x64e1420. The two overflow branches
  reach 0x5bed936 and 0x5bed943. The object supplies line 62 columns
  54 and 23. Matching those coordinates and the target SHA-2 path
  suffix yields two pairs of records. Using 0x64c0100 and 0x64c0118
  resolves both branches. The source path strings differ across builds.
* The verifier applies S + A - P using the GOT slot for type 9 and the
  data address for type 2. It checks both text hashes and computes raw
  differences directly. All 38 differing bytes resolve with 12 fields,
  leaving 704/704 identical without masks. Substituting the valid pair
  0x6400160 and 0x6400178 leaves six differences. The 24-byte CIE matches
  at 0xca6ed8. Recomputing the CIE distance and PC-relative start gives
  72/72 FDE bytes. Flipping bit zero of the start displacement fails.

## Source and limits

Under `src/node115-db/vendor`, crypto-common-0.1.6/src/lib.rs defines
GenericArray aliases through BlockSizeUser and OutputSizeUser. digest-0.10.7
reexports the traits and Output in src/core_api.rs and src/lib.rs.
sha2-0.10.9/src/core_api.rs supplies U64 and U32 for Sha256VarCore.
The direct rustc experiment uses these licensed sources with block-buffer
0.10.4, generic-array 0.14.9, cpufeatures 0.2.17, net-utils' cfg-if 1.0.5
and the L1 precompile vendor's typenum 1.20.1. The two crypto-common
manifests declare MIT OR Apache-2.0. The separate
`src/node115-l1-block-number-precompile/vendor/crypto-common-0.2.2`
uses hybrid_array and was excluded from this build.

The match establishes one compatible consumer ABI and placement.
No crypto-common path was found in the node. Inlined size contracts
cannot identify the historical crate, distinguish 0.1.6, 0.1.7, 0.2.1
or 0.2.2, or recover the dependency graph. Helper addresses are placement
inputs checked against relocations. Helper bodies, panic data bytes,
other precompiles and whole-node equivalence remain outside this comparison.

## Offline replay

From the repository root with work/ present, Python 3 with pyelftools
and installed rustc 1.95.0 with x86_64-unknown-linux-gnu core are required.
The verifier compiles sequentially into temporary work/ storage using
-O and overflow checks. No target or emitted object is run.

```sh
python3 -B research/work-items/RE-002-node115-local23-crypto-common-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-crypto-common-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-crypto-common-proof && shasum -a 256 -c MANIFEST.sha256)
```
