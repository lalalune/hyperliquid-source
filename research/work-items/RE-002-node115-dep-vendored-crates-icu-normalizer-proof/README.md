# RE-002 #3929 · ICU decomposition in Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observation

The vendor inventory and build provenance agree on the single unversioned
`z_vendor/icu_normalizer/src/lib.rs` path at file offset 0x43af05. Six
R_X86_64_RELATIVE records reference its full path at 0x43aee8. The existing
i8595 catalogue already qualifies the three push windows by relocation mask.
This packet tests what the 108 masked bytes reference.

| Caller FDE start | Call to push_decomposition16 | Call to push_decomposition32 |
|---|---|---|
| 0x2ea6c20 | 0x2ea72fe → 0x2ea7d40 | 0x2ea73e8 → 0x2ea8260 |
| 0x2ea74b0 | 0x2ea7b8e → 0x2ea7fd0 | 0x2ea7c78 → 0x2ea8260 |

The verifier rereads PC-relative FDE ranges and CIE links from the ELF using
the index as a locator. Capstone walks direct branches and fallthrough from
each entry, stopping at indirect jumps and assuming calls may return. The
table covers reachable direct edges under that model. It excludes indirect
dispatch and makes no claim of exhaustive CFG recovery.

The two 650-byte bodies and one 645-byte body agree with both locked builds
on 1,837/1,837 unmasked bytes. Each has 34 raw differences. Each object has
nine four-byte RELA fields with addend -4. For each body the replay follows

* Three PLT32 calls to small_index, reserve_one_unchecked and Extend::extend.
  The first two are shared. The 16-bit and packed three-byte paths use
  different extend helpers. Matching the referenced object symbols against
  the four target FDEs gives 1,744/1,744 unmasked helper bytes out of 1,900.
* Three GOTPCREL calls through RELATIVE slots to add/sub/add overflow routines,
  checked against their message literals.
* Three PC32 location references. The candidate object path pointers and
  target dynamic relocations lead to smallvec, icu_collections and
  icu_normalizer. Compare crate-relative paths and exact line/column pairs
  after accounting for Cargo versus vendor roots. The ICU sites at 635:35
  and 680:35 correspond to checked offset plus length in get_subslice.

## Inference and negative evidence

With smallvec 1.13.2 and union, all nine location comparisons agree.
Changing only smallvec to 1.15.1 with union preserves the code matches but
changes all three references to smallvec src/lib.rs from 1124:13 to 1128:13
in the rebuild. Target record 0x6460800 retains 1124:13. This distinguishes
these two build inputs even though the catalogue also associates the reserve
body with 1.16.6. An exploratory default smallvec 1.16.6 build without an
explicit union request gave 782 and 807 bytes for push16 and push32.
The cached ICU 2.0.0 source has closing braces at lines 635 and 680.

The positive candidate is published icu_normalizer 1.5.0 (Unicode-3.0),
archive SHA-256 `19ce3e0da2ec68599d193c93d088142efd7f9c5d6fc9b803774855747dc6a84f`,
archive VCS record 55cd12ebb25c6261492e1e3dfa2e6453c54dde31.
The lock describes the comparison build only. Multiple push16 symbols
fit both target copies. No unique monomorphization, original Cargo graph,
private edits elsewhere, complete normalization data or runtime behavior
can be determined here. Helper-internal relocations remain masked, the
panic callees have only literal checks, and caller bodies are not rebuilt
as part of the proof. No new coverage or gate credit requested.

## Offline replay

Use the repository root with the FDE index, pyelftools, Capstone, GNU ar,
Rust 1.95.0 and Cargo cache containing probe.lock plus smallvec 1.15.1.
The verifier builds an empty consumer under work/ with two jobs and
`--release --locked --offline`, overflow checks enabled. It reads only
the resulting library objects and the captured ELF. No node execution.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-icu-normalizer-proof
python3 "$P/verify.py" > work/icu-replay.txt
diff -u "$P/offline.txt" work/icu-replay.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Output counts are (body bytes, relocation bytes, raw differences).
Location rows are (target VA, build line, build column, node line, node column).
The control redirects the actual push32 call at 0x2ea84a0 to the 16-bit
extend helper in a memory copy. Masked comparison still passes and the
edge verifier must reject it independently of the ELF digest.
