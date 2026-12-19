# RE-002 #11387: serde, serde_core and serde_derive release bound for #115

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: origin/main `3eb0fae87c3e9fddfb4404f048752e72b57ff099`.
- Claim status: the Location, source and string facts are observations. The
  release bound is an inference from them. The 1.0.228/1.0.229 codegen identity
  is measured on a probe crate. It is not measured on #115 functions.
- Scope included: the `z_vendor/serde/` and `z_vendor/serde_core/` directories
  of #115 (two of the 131 rows) and serde_derive, which serde_core pins to the
  same release. Only the in-tree releases 1.0.228, 1.0.229 and 1.0.230 are tested.
- Scope excluded: releases 1.0.220 to 1.0.227 (not in the tree; fetching them
  needs approval), Cargo feature closure, and whole-ELF identity.

## Result

1. **serde_core 1.0.230 is excluded.** #115 has 38 `Location` descriptors under
   `z_vendor/serde_core/`, at 13 distinct (file, line, column) positions.
   1.0.228 and 1.0.229 fit all 13. 1.0.230 has no token at three of them:
   `src/ser/impls.rs:838:13` (descriptor `0x64a0cf0`), `:878:13` (`0x64327a0`,
   `0x64a0d08`) and `:897:13` (`0x64327b8`, `0x64a0d20`). All nine target positions
   in `src/ser/impls.rs` hold the same statement in 1.0.229 at the target line,
   and in 1.0.230 one line earlier. Examples are `out[0] = b'0' + n;` at 773 and
   `serialize_display_bounded_length!(...)` at 838. 1.0.230 dropped a `#[cfg]`
   line above them. The path string is at `0x446ecd`.
2. **serde and serde_derive follow serde_core.** serde 1.0.228 and 1.0.229 pin
   `serde_core = "=1.0.N"`. serde_core 1.0.228, 1.0.229 and 1.0.230 pin
   `serde_derive = "=1.0.N"` under `cfg(any())`. One Cargo graph therefore holds
   one release of all three. serde's own 11 positions (28 descriptors) fit
   1.0.228 and 1.0.229, and do not separate them.
3. **#115 cannot separate 1.0.228 from 1.0.229.**
   - The source changes are small. serde_core changes 12 code lines in 2 files:
     the `seq_impl!` in-place visitor writes `&mut *self.0` for `&mut self.0`,
     and a lint name changes. serde changes 18 lines in 3 files: the same visitor
     and `cfg_attr`. serde_derive changes 531 lines in 11 files, mostly the port
     to syn 3.
   - Both releases emit a private module `__private228`/`__private229`. #115
     contains no `__private2`, `serde::__private`, `serde_core::__private` or
     versioned serde directory string. The vendored paths carry no release.
   - A probe crate (`probe.rs`) was built with rustc 1.95.0 (59807616e), the #115
     compiler, against each in-tree source set. It derives 16 types,
     covering every tagging mode, flatten, borrow, remote, try_from/into and
     with/default, plus the six in-place collections. serde_derive 1.0.229
     expands to different source in 50 normalised lines: it replaces `?` with an
     explicit `Err` arm in the externally tagged `visit_enum` and the adjacently
     tagged `visit_seq`. Under opt-level 3 the generated code still matches.
     All 125 function bodies, 13 identical-code-folding aliases and 103 constants
     are equal. The masks are symbol disambiguators, anonymous-label hashes,
     local label numbers, the CGU name and the `__private22N` module name.
     Source paths are remapped to `/z_vendor/<crate>`, as in #115.
   - Mutation control: removing the `$clear` call from the 1.0.228 in-place
     visitor changes exactly the five `seq_impl!` in-place functions (heap,
     list, deque, hash set, B-tree set) and one B-tree helper. `in_place_vec`
     does not change, because Vec has its own impl.

Lock consequence: serde, serde_core and serde_derive are each **1.0.228 or
1.0.229**. That bound covers the tested releases. Nothing in #115 can choose
between the two, so this is the stated reason the exact release cannot be known.
`src/hl-node/Cargo.lock` locks serde/serde_core/serde_derive 1.0.229, which is
compatible. Releases 1.0.220 to 1.0.227 remain untested. The bound is a range
over tested releases, not a semver interval.

## Reproduce

```
python3 research/work-items/RE-002-i11387-serde-release-bound/verify.py            # re-derive and check, ~5 s
python3 research/work-items/RE-002-i11387-serde-release-bound/verify.py --rebuild  # also rerun the probe builds
```

`verify.py` reads the pinned binary through the `RE-002-node115-data-objects`
Location parser and uses its `token_starts` rule. It rechecks the in-tree
Cargo manifests and sources and compares everything with `records.json`. It
runs seven corruption controls, and all must be rejected: positions moved to
1.0.230 numbering, a dropped Location, a versioned private string, a wrong pin,
a codegen difference, a blind mutation control and a different compiler.
`harness.py` builds offline with `CARGO_HOME` under `work/`, using only
in-repository vendored crates (proc-macro2 1.0.107, quote 1.0.47,
unicode-ident 1.0.27, syn 2.0.119 for 1.0.228 and syn 3.0.10 for 1.0.229). It
emits `-Zunpretty=expanded` (with `RUSTC_BOOTSTRAP=1`) and `--emit=asm
-Ccodegen-units=1`. `harness-result.json` is its raw output. No node execution,
network access or download took place.

## Results and limitations

No progress gate is requested. The probe shows codegen identity for the probe's
instantiations, not for every #115 function. The Serialize side of the derives
is compared as expanded source only. That source is identical in both releases;
the probe has no serializer that would instantiate it. Next question: fetch, with approval, serde_core 1.0.220
to 1.0.227 and score the 13 positions, to close the lower bound.
