# RE-005 · Relocation placement for the dedicated bincode-fork CGU

- Component: `serialization` (no open issue; identity gate open)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: are the 18 masked bodies in 0x1607c70..0x1609aaa raw-equal once
  linked, and do their read-only data and vtables agree with the reconstruction?
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, ThinLTO, overflow
  checks, tikv-jemallocator 0.6.0. The target is parsed, never executed.

## Result

All 201 relocations in the 18 bodies are placed and all 7,366 B equal the target
with no mask. The remaining function of the CGU, the 209-byte `std::io::Error`
[drop glue](../RE-002-node115-bincode-io-error-link/README.md), was already
raw-equal under `rust-core`. One build therefore accounts for every byte of the
19 functions (7,575 B).

Two data blocks were checked as a whole:

| Block | Extent | Contents |
| --- | --- | --- |
| `.rodata` | 0x46a86c..0x46aa98 | 18-arm jump table, 41 names, 13 name lengths |
| `.data.rel.ro` | 0x6403148..0x6403370 | 14 vtables, 13 name pointers |

## Finding: `InvalidDuration::secs` is unsigned

The harness used by the [earlier packet](../RE-005-node115-bincode-fork-cgu-100pct-identity/README.md)
and `src/bincode-fork` declared `secs: i64`. The masked comparison could not see
the error because the only difference is a pointer inside a vtable:

- The vtable at 0x64032a8 names 0x1607e10, the unsigned 64-bit formatter.
- With `i64` the build needs a signed formatter. The CGU has none.
- With `u64` the build gives exactly the 19 functions of the target.
- The public MIT bincode 2.0.1 source also declares `secs: u64`.

[error.rs](../../../src/bincode-fork/src/error.rs) and
[de.rs](../../../src/bincode-fork/src/de.rs) are corrected. Previously a
`Duration` with seconds above `i64::MAX` and invalid nanoseconds was reported with
negative seconds. [invalid_duration.rs](../../../src/bincode-fork/tests/invalid_duration.rs)
fails on the old code and passes now. The earlier packet is left as recorded.

## How destinations are chosen

[rebuild.py](rebuild.py) reduces the object files to [facts.json](facts.json),
resolves every destination, and only then compares.

| Reference | Basis |
| --- | --- |
| This CGU's names and tables | Compiled section order, laid out after the only `.rodata` jump table that decodes to the compiled labels |
| Vtables and name pointers | Record content and decoded `R_X86_64_RELATIVE` pointers; together they fill one contiguous block |
| Functions in this CGU | Only full-body match inside the CGU |
| core's private strings and vtable | Full-body matches of core and std functions outside the CGU that use the same compiler symbol, filtered by content |
| `pad_integral`, `DebugStruct::field`, `fmt::write` and others | Pinned [external slots](../RE-002-node115-thinlto-external-slots-link/) |
| 4- and 8-byte constants | Only aligned copy inside the cluster of same-length string pointers (54 and 76 pointers) |
| Format template | Only copy inside the span of 808 `Location` path strings |

## Limits

- 0x1607fc0 and 0x1609490 have equal bodies. A vtable fixes the first; the second
  symbol takes the other address.
- The vtables at 0x6403148 and 0x64032a8 are equal records, because the `usize`
  and `u64` formatters are folded. They are assigned in object-file order.
- The `Duration` vtable is third in the target and twelfth in this build. Every
  other record keeps its relative order. The cause is not known, so the source
  order of the original is not fully reproduced.
- Three core strings have a single outside function as evidence.
- Only `.text`, `.rodata` and `.data.rel.ro` content is covered. Unwind records and
  the caller-crate codecs are not. The component identity gate stays false.

## Controls

All rejected: 201 fields shifted by 8, 2,969 substitutions of another destination
with the same role, and 18 single-bit body changes.

## Reproduce

```sh
p=research/work-items/RE-005-node115-bincode-fork-cgu-reloc-placements
cargo +1.95.0 fetch --locked --manifest-path $p/harness/Cargo.toml   # once, if not cached
python3 -B $p/rebuild.py --check      # committed bodies, no compiler
python3 -B $p/rebuild.py --rebuild    # offline recompile, identical outputs required
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_bincode_fork_cgu_reloc_placements_115
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
```

Next question: which caller-crate codecs among the 89 composites belong to
serialization, so that a complete function denominator can be stated?
