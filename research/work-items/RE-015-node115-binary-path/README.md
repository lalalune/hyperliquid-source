# RE-015: node #115 binary path selector 0x1564870 (relocation-qualified rebuild)

- Issue: #3909 (RE-015 constants lane; STATIC_CONFIG consumer). Component allocation: `foundation` (inferred: the
  function own panic Location is `base/src/build_mode.rs:175:30`).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: one complete `.eh_frame` FDE, `[0x1564870, 0x1564b2b)`, 699 B. Static analysis only; the node was never executed.

## Result

`harness/` (MIT, rustc 1.95.0, ThinLTO, jemalloc, `codegen-units = 256`, linked with `-Wl,--emit-relocs`) produces a
699-byte `base::binary_path`. Against the node body: **586/699 bytes raw-equal; every other byte lies inside the 30
linker-emitted `.rela.text` fields** (`byte_progress.compare` reports `relocation_qualified`). No other FDE of the same
size is masked-equal (no twins). [records.json](records.json) lists every external operand and how it was checked:
4 rustc format templates and the `debug`/`release` literals are byte-equal to the harness; both STATIC_CONFIG force
vtables are listed in RE-015 static-config-force-instances; the three Locations are decoded (two std `once.rs:219:20`,
one `base/src/build_mode.rs:175:30`); GOT destinations are STATIC_CONFIG, memcpy (GLOB_DAT) or registered windows.

Reconstructed shape (names other than the observed strings are labels chosen here):

```rust
pub enum BuildType { Test(Crate), Debug(Profile), Release(Profile) }   // Profile = { Study, Live }
pub fn binary_path(name: &str, build: BuildType) -> (String, bool) {
    if build == BuildType::Test(Crate::Base) { (name.to_string(), false) }
    else if name == "run-client" { (format!("{}/code/run-client", STATIC_CONFIG.cham_dir), false) }
    else { (awsb::aws_build_path(format!("{}/{}", build.build_dir(), name).as_str()), true) }
}
// other crate: pub fn aws_build_path<S: Display>(sub: S) -> String { format!("{}/aws_build/{}", STATIC_CONFIG.cham_dir, sub) }
```

## Observations (binary-backed)

- The derived Debug impl at `0x156f110` prints `Test(` + Crate Debug (`0x1534270`) for tag 0, and for tags 1 and 2
  prints `Debug`/`Release` followed by `(` and a two-valued payload printed as `Study` (0) or `Live` (non-zero).
  So both `Debug` and `Release` carry a payload byte. This is why the entry test is
  `mov eax, r8d; or al, cl; je` (payload and tag compared together) with the `to_string` arm out of line.
- The aws arm uses force vtable `0x63fc070` and `<String as Display>` copy `0x14fcb40`, the same pair the tilde
  expander `0x1500c10` uses; the run-client arm uses `0x63fe308` and `0x155c6e0`, shared with neighbours
  `0x1562300`, `0x1562670` and `0x1568b20`. The aws arm therefore comes from code of another codegen unit/crate.
- In the aws format the `sub` argument is displayed through `<&str as Display>` (`0x15ebba0`, the same pointer
  the `{}/{}` format uses, kept in `r14`).

## Inferences and limits

- The aws arm is modelled as a generic helper in a separate crate. That reproduces both the separate vtable pair and
  the shared `&str` Display pointer; its real name, crate and signature are not observed.
- `Crate`, `Profile` and helper names are labels. Only `Crate::Base == 0` and `Profile` having two values are observed.
- Negative results, rebuilt by [variants.py](variants.py) and logged in [offline.log](offline.log): payload-free
  `Debug` (695 B, 135/156 instructions, entry test and `to_string` placement inverted), non-generic `&str`
  helper (706 B), aws arm written inline in the base crate (742 B).
- Build sensitivity (logged by [cgu_sensitivity.py](cgu_sensitivity.py)): an explicit `codegen-units = 16` also gives
  699 B, but removing the line (cargo default, also 16 units) gives 691 B with a different symbol hash, so the result
  is sensitive to build settings; our inference (not tested further) is that the crate-metadata hash feeds codegen-unit partitioning. The committed 256 setting gives the
  same `ours.bin` at the packet path and from an independent copy at another path. The node real setting is unknown.
- No claim about the callers, the other uses of `BuildType`, or the `src/node115-base` crate. This packet credits one
  window only (newly registered: `node115-foundation-binary-path-1564870` in `research/byte-windows/fp-foundation.json`).

## Replay

```sh
python3 research/work-items/RE-015-node115-binary-path/verify.py --check     # no compiler needed
python3 research/work-items/RE-015-node115-binary-path/verify.py --build     # rebuild ours.bin/ours.json, then recompute
python3 research/work-items/RE-015-node115-binary-path/variants.py           # negative variants
python3 research/work-items/RE-015-node115-binary-path/cgu_sensitivity.py    # codegen-unit sensitivity
python3 -m unittest tests.test_foundation_binary_path_115
```
