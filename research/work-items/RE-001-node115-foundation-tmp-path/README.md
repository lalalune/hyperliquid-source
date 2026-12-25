# RE-001 #3906 · Staging path selection and error ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input commit `0673df0e815577c57fdb572571b0f913cae7db60` plus the
[base reconstruction](../../../src/node115-base/src/fu.rs) in this change.
The scope is the FDE `0x1502f90..0x1503323` and the writer's prefix through
its first file-write call. Names in the Rust implementation are inferences.

## Which root and which name?

The [earlier candidate](../RE-009-node115-tmp-path/README.md) used the
name `tmp_dir` for an offset. The [configuration layout](../../../src/global-constants/src/static_config.rs)
and an independent build now distinguish three fields. The branch at
`0x1502fdc` checks the Once state at +80. After either path, the addition at
`0x1502fe2` selects +24, the application directory `cham_dir`. The primary
formatter receives a String reference there, followed by slices for `tmp`
and the input. The writer at `0x15024a0` already prepends
`fu_write_string_to_file_tmp/` before calling through `0x64e09f0` at
`0x150252e`. The helper accepts the full name. It preserves repeated
slashes and prefixes the entire primary with `/tmp/` on retry.

| Build input | Bytes | Observation |
| --- | ---: | --- |
| `home_dir` | 911 | No +24 adjustment. Extent differs. |
| `cham_dir` | 915 | 790 bytes equal directly, 789 of 799 equal outside 29 four-byte fields. |
| `code_dir` | 915 | Only byte +85 changes from the application-directory build, from 24 to 48. |

[Extraction](verify.py) checks the three references the original comparison
left unbound. Slot `0x64e0918` has a single RELATIVE writer to `0x64f06c0`,
whose initial pointer resolves to `0x17785f0`. The initial Once state is 3.
The force table at `0x63fc070` has methods at +24 and +32 pointing to
`0x150be10` and `0x15005d0`. Both 102-byte FDEs agree outside their
three compiler fields, including the reference to the unwrap location at
`0x63fc098`. The slow call uses `0x63fc008`. Both locations match the compiler
path and descriptors for `library/std/src/sync/once.rs`, line 219, columns
49 and 20 respectively. This identifies the operands. No runtime value of
the configuration has been observed.

## When is each value released?

The [factory analysis](../RE-012-temp-path-factory-115/README.md) and
[writer analysis](../RE-009-node115-restore-publication-staging/README.md)
describe the ordinary calls. The new [interpreter cases](trace_path.py)
check ownership in the return slot during error destruction and follow the
eight protected ranges of the identical 60-byte exception tables.

| Outcome | Observed in #115 |
| --- | --- |
| Primary prepared | Move the primary to the return slot at `0x150323b`. |
| Retry succeeds | Write the fallback at `0x1503261`, drop error 1 at `0x1503274`, then release the primary by capacity. |
| Both attempts fail | Drop error 2 at `0x150321c`, free the fallback, drop error 1 at `0x1503239`, then move the primary. |
| Fallback formatting unwinds | Enter `0x15032d4`, drop error 1, free the primary, resume. |
| Fallback preparation or second error drop unwinds | Enter `0x15032d9`, free the fallback, then follow the same cleanup. |
| First error drop unwinds on an ordinary exit | Enter `0x1503301`, free the primary and resume. |
| First error drop unwinds during cleanup | The action at `0x15032f7` leads to `0x15032fb` and the panic-in-cleanup call. |

Binding the first error in Rust keeps it alive across fallback formatting
and preparation. The callback test records the destructor order. The
resolver supplies the application-directory String so the base library
needs no dependency on the global configuration crate.

## Comparison limits

The [probe](fu.rs) instantiates the new base function with the real lazy
configuration and an inlineable preparation routine. The base record
writer's version forces a separate call. The probe's standalone
`ensure_dirs` agrees at `0x15020f0` outside six fields. The String and
slice callbacks agree at `0x14fcb40` and `0x15ebba0` outside one field each.
Two other bodies in this build have unequal extents. The directory probe
is 221 bytes versus 291 at `0x1500a60`, and the error closure is 108
versus 115 at `0x1500b90`. Their call sites and argument contracts are
checked separately from their implementations.

The fresh helper section has the exact SHA-256 of the first 915 bytes
of [the earlier object archive](../RE-009-node115-tmp-path/rebuilt.bin).
The new [object records](objects.json) retain its fields, associated
symbols, helper bodies and negative controls. The ten remaining bytes
encode different register assignments for the fallback directory.
The node keeps its pointer in RBP and length in R13. The build reverses
them. There is no register mask or new coverage credit. Identity and the
component denominator remain open.

Both streams are interpreted independently. In the unplaced stream,
symbol references resolve at operand reads or calls. No instruction bytes
are patched. Each of 57 cases checks identical ordered instruction addresses
and boundary events, including six runs from the writer through the write
arguments. The runs visit 215 helper instructions and 48 caller instructions
in 7,932 steps per stream. Callees including the formatters, path operations,
error constructors, allocator and filesystem are modeled. Tags outside
7–9, a null parent, failed UTF-8 conversion, exceptions and double faults
are injected controls. Some are unreachable with ordinary formatted strings.
This does not establish filesystem behavior or equivalence for all inputs.

## Reproduction

Run from the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2
and Python 3.14.10. Only independent code is compiled. The captured node
is read as data. The first verifier command works without a Rust build.

```sh
p=research/work-items/RE-001-node115-foundation-tmp-path
out=work/tmp-path-3906
python3 -B "$p/verify.py"
bash "$p/build.sh" "$out"
python3 -B "$p/verify.py" --build "$out"
python3 -B research/work-items/RE-009-node115-tmp-path/match.py --verify
python3 -B -m unittest discover -s tests -p 'test_*tmp_path_115.py' -v
CARGO_TARGET_DIR="$PWD/$out/test" cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml -j 2
```

[Offline output](offline.log) includes the original negative result,
fresh comparison, relevant Rust test lines and focused Python results.
