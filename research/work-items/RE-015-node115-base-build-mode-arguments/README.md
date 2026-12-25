# RE-015 node #115 base build_mode argument summary 0x1568de0 (partial)

Status: superseded. [build-mode-initializer](../RE-006-node115-transport-4of4-dec24-build-mode-initializer/README.md) matches all
2,364 bytes with this source; the grouping in codegen units was missing. The text below is the state before that.

Partial, not matched. The rebuild agrees with the node in frame size and in the ordered list of calls,
but not in register assignment or block placement, and it is 35 bytes longer. Since run 11 (2026-12-22) it is registered
as the unmatched extent-mismatch candidate node115-foundation-build-mode-arguments-1568de0 (fp-foundation.json):
the source is the committed linked body ours.bin (2,399 B) of the default harness build, checked by extract.py --check.

Target: node #115 `0x1568de0..0x156971c` (2,364 B, 538 instructions), the initializer of the base
`build_mode` LazyLock (component foundation, base crate region; see `src/node115-base/src/build_mode.rs`).
It takes the output `String` pointer in rdi and is reached only through the LazyLock function pointer.

## Observations (from the binary)

- Calls, in address order: `std::env::args_os`, `<Args as Iterator>::next`, `str::trim_matches`, `alloc::fmt::format_inner`,
  `sdallocx` x2, the `simd_contains` closure x5, `malloc`, `memcpy`, `simd_contains`, `sdallocx`, `memrchr`, `malloc`, `memcpy`,
  `sdallocx` x2, then the tail (`trim_matches`, `malloc`, `memcpy`) and the panic/cleanup blocks, with
  `<vec::IntoIter<T> as Drop>::drop` (the inlined `drop_in_place::<Args>`) in the cleanup pad.
- The assertion string at 0x4676f8 is `assertion failed: !arg.ends_with('/')` (length 0x25), so the source has
  `assert!(!arg.ends_with('/'))` on a variable named `arg`.
- The `/cham/` substring test is the inlined `str::contains` (SSE2 two-load compare, 0x14 / 0x15 length bounds).
- `rfind('/')` has `memrchr` inlined (SWAR loop on 0x2f2f2f2f2f2f2f2f); `rfind('-')` calls `memrchr` (GOT 0x64e12a0).
- Frame 0x128, out pointer spilled at rsp+0x78, `text` String at rsp+0 initialised before `args_os`.

## Source that comes closest (harness/base/src/build_mode.rs)

```rust
fn argument_summary() -> String {
    let mut text = String::new();
    for mut arg in std::env::args() {
        if arg.starts_with("--") { continue; }
        if arg.contains("/cham/") {
            assert!(!arg.ends_with('/'));
            if let Some(slash) = arg.rfind('/') {
                arg = arg[slash + 1..arg.len()].to_owned();
                if let Some(dash) = arg.rfind('-') { arg = arg[..dash].to_owned(); }
            }
        }
        text = format!("{} {}", text, arg.trim());
    }
    text.trim().to_owned()
}
```

Result (offline.log): ours 2,399 B / 539 instructions; mnemonic LCS 497/538; operand-exact LCS 294/538;
frame 0x128 equal; call sequence equal.

## Inferences (build experiments, all in offline.log)

- `codegen-units = 1` for the base crate leaves both `memrchr` calls out of line (harness source: 2,169 B, frame 0x138;
  open_range.rs: 2,137 B, frame 0x148); 2 or more units inline the slash `memrchr` as in the node. The harness uses 16 (cargo's default).
- With an open range `arg[slash + 1..]` (variants/open_range.rs) the first `to_owned` keeps a `js` capacity-overflow check,
  spills the new pointer and the frame grows to 0x148 (2,502 B, exact 248/538).
  Writing the end as `arg.len()` removes the check and gives the node's 0x128 frame. This is a build device that reproduces
  the node's proof that the length fits; it is not shown that the original source spells it that way.
- Variants in harness/variants (each run in offline.log): rsplit_once.rs, split_at.rs, to_string.rs, mutarg.rs (re-bound item),
  endstr.rs (str pattern in the assert), inl.rs (inline format args), pubfn.rs. None improves on the harness source.
  shadow.rs (match arms instead of reassignment) moves the drop of the old `arg` away from the node position.
- Remaining differences: the 4x-unrolled `contains` remainder loop is placed after the unrolled body in the node and inline in ours,
  and the callee-saved registers are assigned differently (node: rbx = next slot, r15 = sdallocx / loop index,
  r14 = 0x80 mask / found flag, rbp/r12/r13 = cap/ptr/len of `arg`). The size difference comes from that register choice
  (REX and SIB encodings) and padding.

- Run 11 sweep (sweep.sh, output in offline.log): five more source-surface variants (neg.rs negated
  starts_with instead of continue, asstr.rs, letexpr.rs borrowed slice then to_owned, strfrom.rs String::from,
  into.rs) give identical numbers (2,399 B, 497/294). Base codegen-units 4, 8, 16 and 32 are identical;
  2 gives 2,393 B and 538 instructions (the node count) but mnemonic LCS 496, operand-exact 293; 1 gives 2,169 B.
  inline-threshold=205 gives 2,553 B (frame 0xd8), target-cpu=x86-64-v2 2,383 B with the slash memrchr out of line,
  debuginfo=1 no change. The remaining gap is not in these source spellings or knobs.

## Unknowns

- Which source or build difference changes the block frequencies that decide the loop placement and register assignment.
  The harness base crate holds only this function; the node's base crate is large, and its unit split is not reproduced.

## Reproduce

```
P=research/work-items/RE-015-node115-base-build-mode-arguments
$P/build.sh $OUT                                  # prints the binary path
python3 $P/compare.py $OUT/target/release/build_mode_app
$P/build.sh $OUT $P/harness/variants/open_range.rs
python3 $P/extract.py $OUT/target/release/build_mode_app
python3 $P/extract.py --check
bash $P/sweep.sh $OUT2
```
Needs rustc/cargo 1.95.0 and the crates.io registry cache for tikv-jemallocator 0.6.0 (offline).
offline.log records every command and output behind the numbers above.
