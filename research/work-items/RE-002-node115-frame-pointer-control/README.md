# RE-002: does `force-frame-pointers` change a matched node #115 Rust function?

- Component ID: `foundation` (build provenance only; no component ownership or gate).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Analysis base: `e66f5aacf687d343f684ca6aea66af015350463c`.
- Claim status: observed compiler output and target bytes; inferred `force-frame-pointers=no` for the matched compilation; other invocations unresolved.
- Scope: one already registered `core::error::Error::cause` window, `0x14c5850..0x14c5865`. No dependency version, fork, Serde type, link layout, new coverage window, or target execution is included.

## Reproduce

Use Linux x86-64 with Python 3, pyelftools, GNU binutils, and the pinned rustup 1.95.0 toolchain. The probe uses only the published standard library; it has no Cargo manifest or third-party package input. From the repository root:

```sh
p=research/work-items/RE-002-node115-frame-pointer-control
python3 "$p/verify.py"
python3 "$p/test_controls.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the complete target, checks the target FDE and bytes, and invokes rustc four times: two fresh output directories for each flag value. It reads compiler objects and the captured ELF as data. It never executes the target or the compiled probe. Temporary outputs are placed under ignored `work/` and removed on completion. The common compiler arguments and the one changed argument are recorded in `records.json`; temporary output paths are normalized to `<temporary>/...` so repeated records are byte-stable.

Recorded environment: Ubuntu 24.04 Linux x86-64, Python 3.12.3, rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2). The recorded analysis base is above; the PR records the final tested commit.

## Evidence

All target addresses are link-time ELF virtual addresses. The authenticated `.text` mapping places `0x14c5850` at file offset `0x14c4850` (a `0x1000` VA-to-file bias); its complete FDE ends at `0x14c5865`, exactly 21 bytes. Focused disassembly gives:

```text
0x14c5850  48 8d 4f 04        lea    0x4(%rdi),%rcx
0x14c5854  31 c0              xor    %eax,%eax
0x14c5856  83 3f 0a           cmpl   $0xa,(%rdi)
0x14c5859  48 0f 44 c1        cmove  %rcx,%rax
0x14c585d  48 8d 15 7c 36 f3 04  lea 0x4f3367c(%rip),%rdx
0x14c5864  c3                 ret
```

The PC32 field at body offset 16 resolves to target VA `0x63f8ee0`. That destination is an observed target fact; the unplaced probe does not claim the same link destination. No caller, callee, new function boundary, or broad address survey is inferred. The target read is limited to this registered FDE.

The independently authored `probe.rs` defines an eight-byte error enum whose eleventh variant (discriminant 10) carries a four-byte child error at offset four. Its `source` implementation returns that child only for this variant. Converting the concrete error to `&dyn Error` instantiates the standard library's default `cause` method. This is inferred probe semantics, not recovered node source. The compiler symbol name identifies the standard-library method; the standalone receiver is a stand-in.

## Implementation and comparison

The build uses `opt-level=3`, `overflow-checks=yes`, thin LTO, 16 codegen units, saved temporary objects, and `force-frame-pointers=no` or `yes`. No other probe option changes. The method is selected by its discriminant-check instructions rather than a symbol hash, and its compiler `STT_FUNC` must cover the complete executable section.

| Setting | Complete source extent | Target extent | Comparison |
| --- | ---: | ---: | --- |
| `force-frame-pointers=no` | 21 bytes | 21 bytes | 17/17 non-relocation bytes equal; one four-byte PC32 field masked; relocation-qualified |
| `force-frame-pointers=yes` | 26 bytes | 21 bytes | unmatched complete extents; no aligned-byte credit |

The `yes` body adds `55 48 89 e5` (`push rbp; mov rbp,rsp`) at entry and `5d` (`pop rbp`) before `ret`. This is not a relocation difference and cannot fit the authenticated target FDE. Full source and target body hex, object hashes, symbols, relocation rows, and exact arguments are in `records.json`.

Two fresh builds per setting produced identical selected complete objects, function bytes, symbols, and relocation rows. The focused tests and the integration replay also corrupt the discriminant immediate, which must fail relocation-qualified comparison. Changing only the recorded PC32 field remains masked, demonstrating the exact normalization boundary. An unequal-extent comparison is rejected rather than padded or truncated.

## Results and limitations

**Finding:** under the otherwise identical, target-matched Rust 1.95.0 recipe, `force-frame-pointers=no` reproduces this function and `force-frame-pointers=yes` does not. This supplies the distinguishing target-matched pair missing from `RE-002-node115-entry-cfa`; it supports `no` as an inferred build setting, not an exact embedded flag.

The original compiler invocation is unavailable. This single function cannot exclude per-crate overrides in other units, and some functions emit the same bytes under either setting. Native C/C++ frame policies, link settings, CPU features, LTO, codegen-unit count, and other unresolved build fields are outside this packet. No new byte window or acceptance gate is requested; the existing registered window retains its prior source and credit.

Next question: does a second target-matched Rust function from an independent compilation unit impose the same setting, or reveal a per-crate override?
