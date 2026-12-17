# RE-015: node #115 large par_filter_map result warning 0x46dc2d0 and its usize field formatter 0x41ca780 (relocation-qualified rebuild)

- Issue: #3909 (RE-015 constants lane; STATIC_CONFIG consumer from the lane census). Component allocation: `foundation`
  (inferred: a parallel-collection helper diagnostic; no direct `call rel32` caller was found, so the owning crate is
  not observed). It is not credited to constants.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: two complete `.eh_frame` FDEs, `[0x46dc2d0, 0x46dc44f)` (383 B) and `[0x41ca780, 0x41ca7f8)` (120 B). Static analysis only; the node was never executed.

# Result

`harness/` (MIT; the RE-015 tilde-expander `global_constants` copy plus one new crate `pfm`; rustc 1.95.0, ThinLTO,
jemalloc, `codegen-units = 256`, linked with `-Wl,--emit-relocs`) produces a 383-byte `pfm::check_par_filter_map_res`.
Against the node body: **321/383 bytes raw-equal; every other byte lies inside the 16 linker-emitted `.rela.text`
fields** (`byte_progress.compare` reports `relocation_qualified`). No other FDE of the same size is masked-equal
(no twins). [records.json](records.json) lists every external operand and how it was checked:

- `.rodata` literal `large par_filter_map res` and the 37-byte rustc 1.95 format template
  (`{} @@ [res_len: {:?}] @ [orig_len: {:?}]`; the trait is not encoded in the template) are byte-equal to the harness;
- STATIC_CONFIG cell `0x64f06c0`, force vtable `0x6411220` (listed in RE-015 static-config-force-instances) and force
  Location (std `once.rs:219:20`), each used twice;
- `.bss` byte `0x64ffe80`, bound to the harness crate-private `AtomicBool` symbol;
- `alloc::fmt::format_inner`, `Once::call` and `sdallocx` are registered windows; `_Unwind_Resume` is the PLT import;
- the two argument formatters (callee chain checked by `verify.py`, not hidden by the relocation mask):
  `0x41ca900` (registered, abci window) is masked-equal to the harness `<LimitedDisplay<fmt::Arguments> as Display>::fmt`;
  `0x41ca780` is masked-equal to the harness `<LimitedDisplay<&usize> as Debug>::fmt`, and its inner callee
  `0x46dcde0` (registered rust-core window) is masked-equal to the harness `<&usize as Debug>::fmt` (421 B).
  [formatters.py](formatters.py) repeats the formatter comparison for both monomorphs.

`0x41ca780` itself is credited from the same link: `formatter.bin` (the harness Debug monomorph, 120 B) is **102/120
bytes raw-equal, every other byte inside its 5 relocation fields**. Its inner format template (`c000`) and the `[...]`
suffix literal are equal to the harness; its writer vtable `0x6482698` binds `write_str`/`write_char`/`write_fmt` to
three registered windows (recorded in `records.json`). 86 other 120-byte FDEs are masked-equal to it but call other
inner formatters; they are listed as siblings and are not credited.

Reconstructed shape (function, crate, predicate and flag names are labels chosen here):

```rust
static FLAG: AtomicBool = AtomicBool::new(false); // written elsewhere (set_flag)
fn quiet(a: AwsName) -> bool { matches!(a, SoloTestnet..=RpcMainnet2 | Ea2 | SoloSandbox) }
fn heavy(a: AwsName) -> bool { matches!(a, HeavyTestnet | HeavyMainnet | WebSandbox) }
pub fn should_log() -> bool {
    quiet(STATIC_CONFIG.aws_name) || heavy(STATIC_CONFIG.aws_name) || FLAG.load(Ordering::Relaxed)
}
pub fn check_par_filter_map_res(res_len: usize, orig_len: usize) {
    if res_len > 20_000 {
        let msg = format!("{} @@ [res_len: {:?}] @ [orig_len: {:?}]",
            LimitedDisplay(format_args!("large par_filter_map res")), LimitedDisplay(&res_len), LimitedDisplay(&orig_len));
        // the lengths use the LimitedDisplay Debug impl (0x41ca780, inner 0x46dcde0)
        if should_log() {}
        drop(msg);
    }
}
```

# Observations (binary-backed)

- Entry stores both arguments and returns unless `rdi > 0x4e20` (20000). The message is a literal `fmt::Arguments`
  (second word `0x31` = 2 x 24 + 1) wrapped in the 10,000-byte bounded Display, as in the RE-009 abci diagnostics.
- After `alloc::fmt::format`, the gate checks the STATIC_CONFIG Once state, tests `aws_name` (`+0x48`) against
  `19..=26`, `10` and `32`, checks the Once state again, tests the bit mask `0x8000c000` (14, 15, 31), and otherwise
  loads the `.bss` byte `0x64ffe80`. Every path then frees the String. This body emits no log output.
- The force vtable `0x6411220` is the copy that RE-015-node115-static-config-force-instances places in the constants CGU
  (one of 15 per-crate copies), so 0x46dc2d0 is compiled in the same crate as `global_constants`. That crate also holds
  action-wire code that uses the same vtable (for example the error `to_string` at `0x46de430`, and the code around
  `0x46d8000..0x46e0000`), so the crate does not decide the component; the `foundation` allocation stays an inference.
- A raw scan of `movzx r32, byte [rip+disp]` found this flag in only two FDEs: this one and `0x44789d0` (2715 B, the
  same inlined gate; not examined further). The scan is not part of the committed log.

# Inferences and limits

- That the flag is a crate-private, written `AtomicBool` is inferred from codegen. A `pub` static is reached through
  the GOT (386 B, 88/89 instructions); a private static that is never stored folds away (354 B, 69/89). Reading
  `aws_name` once gives a single force path (322 B, 43/89). `codegen-units = 16` gives the same instructions.
  [variants.py](variants.py) rebuilds these negative results; [offline.log](offline.log) records them.
- The source probably used a logging macro whose output is compiled out; its exact spelling and names are not observed.
- This packet credits two windows in `research/byte-windows/fp-foundation.json`:
  `node115-foundation-par-filter-map-warning-46dc2d0` (first landed in d1ce1d9dd9) and the newly registered
  `node115-foundation-limited-display-debug-usize-41ca780`.
- Correction to d1ce1d9dd9: that version formatted the lengths with `{}` (Display, inner `<&usize as Display>::fmt`).
  The 0x46dc2d0 body was still masked-equal, but its `+103` callee was a different function from the node one.
  The `{:?}` spelling makes the whole callee chain equal, and `verify.py` now checks it.

# Replay

```sh
python3 research/work-items/RE-015-node115-par-filter-map-warning/verify.py --check     # no compiler needed
python3 research/work-items/RE-015-node115-par-filter-map-warning/verify.py --build     # cargo +1.95.0, vendored registry
python3 research/work-items/RE-015-node115-par-filter-map-warning/variants.py           # negative results
python3 -m unittest tests/test_foundation_par_filter_map_warning_115.py
```
