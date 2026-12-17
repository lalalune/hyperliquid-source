# RE-012 — Which codegen setting lowers the second gossip panic cleanup?

Component `node-runtime`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked hexadecimal VAs, ends exclusive. The captured ELF was read
as data only. The only program run was the rebuilt PGO probe (`rootbin.rs`),
which never panics.

## Evidence

Change types: non-ui. Partial, negative result. No byte credit, no gate.

Test results: [validation.txt](validation.txt) records the toolchain, the 16
object paths and the verifier rows. [records.json](records.json) keeps each
configuration, its body hash, size, dispatch kind, release-call counts and the
number of instructions that align with the target (operands of RIP-relative,
call and branch instructions masked). `verify.py --self-test` checks the native
body hash and structure and has 4 corruption controls that fail closed.
Rust 1.95.0 (the same rustc as the target `.comment`), Capstone 5.

## Reproduce

```bash
p=research/work-items/RE-012-node115-gossip-cleanup-lowering
bash "$p/build.sh" work/lowering
python3 -B "$p/verify.py" artifacts/node/115/hl-node --self-test $(cat work/lowering/objects.txt)
python3 -m pytest -q tests/test_node115_gossip_cleanup_lowering.py
```

The build reuses `error.rs`, `startup.rs`, `probe.toml` and `probe.lock` from
[the ownership packet](../RE-012-node115-gossip-error-ownership/). `root.rs`
and `rootbin.rs` are the cdylib and executable roots for the three-crate builds.
Two rows use `RUSTC_BOOTSTRAP=1 -Zshare-generics=no`.

## Observations (target)

- 2cbfc40..2cbfd05, 197 bytes, 56 instructions, body SHA-256
  `7636055d…be5494`. The panic Location 644e428 is `node/src/startup.rs:355:17`.
- The panic setup (13 instructions through `ud2`) has the same instruction
  sequence as the O3 rebuild and as the matched twin 2af6530.
- The landing pad bounds the outer index with `cmp al,0x13; ja`. It then tests
  `bt 0x70003` (outer 0, 1, 16, 17, 18), then `cmp 3` and `cmp 0x13`. No jump table.
  Inner tags are tested in the order 0x20, 0x13, 0x10.
- Both release sites are inlined: capacity at `[rbx+rax]`, pointer at
  `[rbx+rax+8]`, with `rax` 8 or 0x20, then `xor edx,edx` and a call through
  slot 64df4a0. `_Unwind_Resume` is called from two places.

## Results (rebuilds)

| Configuration | Bytes | Dispatch | Release calls | Panic setup equal | Aligned instructions |
| --- | ---: | --- | --- | --- | ---: |
| target 2cbfc40 | 197 | bit test | 2 inline | — | 56 |
| O3 ThinLTO (ownership build), also O2 startup | 187 | jump table | 2 inline | yes | 29 |
| O3 + `-C jump-tables=no` | 220 | compare chain | 2 inline | yes | 25 |
| O3 + `-jump-table-density=40` | 217 | jump table | 2 inline | yes | 22 |
| Os, any root level, cdylib or bin | 181 | bit test | 2 calls to std `RawVecInner::deallocate` | no | 23 |
| Oz startup | 155 | bit test | 2 calls to std `RawVec<u8>::drop` | no | 23 |
| Os startup, fat LTO | 185 | bit test | 2 calls, not inlined | no | 22 |
| Os, `-Zshare-generics=no` | 203 | jump table | 2 inline | no | 22 |
| O3 with probe PGO profile | 201 | jump table | 2 inline | no | 25 |
| O3, panic root `#[cold]` | 187 | jump table | 2 inline | yes | 29 |
| O3, panic root `#[optimize(size)]` | 197 | jump table (0x10..0x13) + compares | 2 inline | no | 18 |

## Inferences and unknowns

- Inference: the target dispatch is the size-optimized switch lowering (Os
  reproduces the bit mask, bound, outer case order and the 8/0x20 offset reuse;
  its inner tag order is 0x10, 0x13, 0x20).
  The target prologue and inlined releases are not Os output. With Os the
  release stays a call to std (gimli copy) that neither ThinLTO nor fat LTO
  inline. Without shared generics, the release is inlined before the arms merge
  and the jump table returns.
- Unknown: the setting that gives O3 IR with size-optimized lowering for this
  landing pad. Untested: a real PGO profile from the node (not available),
  a different codegen-unit split, and a
  `drop_in_place` copy from another crate.
- Per-function attributes (rows added 2026-12-17): `#[cold]` on the panic root
  leaves the body byte-identical to plain O3 (same SHA-256), so the cold
  attribute alone does not trigger size-optimized switch lowering.
  `#[optimize(size)]` (the pre-LTO IR carries both optsize and minsize, see validation.txt) changes the prologue and
  materializes constants with push/pop; it is also not the native body.
- No configuration matches. No window, denominator or gate change is claimed.
