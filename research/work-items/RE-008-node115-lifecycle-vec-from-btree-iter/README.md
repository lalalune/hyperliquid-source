# RE-008: node #115 `Vec<(K, V)>::from_iter(btree_map::IntoIter<K, V>)` (`0x3dcf5a0..0x3dcf8b1`): relocation-qualified byte match

- Component ID: `staking` lane (issue #3928); the window is dependency code (`rust-alloc`), credited to `foundation`, no first-party credit
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observations (anchors, byte match, resolved relocations, LSDA equality) + inferences (K/V layouts, allocator shape)
- Scope: the one FDE `0x3dcf5a0..0x3dcf8b1` (785 B) and its LSDA. Callee bodies are excluded (they are separate registered windows).
- Progress: no gate change. New window `node115-staking-lifecycle-std-callee-3dcf5a0` (not registered before; relocation-qualified, not raw-equal).

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-lifecycle-vec-from-btree-iter/verify.py
(cd research/work-items/RE-008-node115-lifecycle-vec-from-btree-iter && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the ELF digest, asserts the anchors below, builds `candidate.rs` with
`rustc +1.95.0 --edition=2021 --crate-type=cdylib -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=16 -C save-temps`
in a temporary directory, takes the post-ThinLTO `.rcgu.o` section of the one
`<Vec<T> as SpecFromIterNested<T, I>>::from_iter` monomorph, and requires: equal length, 0 bytes different outside
relocation fields, every relocation field resolving in the #115 body to the expected address, and the whole
`.gcc_except_table` section equal to the target LSDA bytes. `offline.log` is the raw run; `verify-output.json` its report.
Static analysis and compilation only.

## Observations (asserted by verify.py)

| Item | Value |
| --- | --- |
| FDE | `0x3dcf5a0..0x3dcf8b1` (785 B) with LSDA `0x30e014` (TType encoding `0x9b`, 9 call sites) |
| Callers (rel32 E8/E9 scan of executable PT_LOADs) | exactly `0x3c3e695` and `0x3c3ec90`, both inside `c_staking_validator_lifecycle` `0x3c3d480..0x3c3f412` |
| Byte comparison | 785/785 B length, 14 relocation fields, **0 non-relocation differences**, 730 B raw-equal |
| LSDA | 64 B source `.gcc_except_table` section (no relocations) equals the target bytes at `0x30e014` |
| PLT32 `IntoIter::dying_next` (x5) | `0x390c0c0` = registered window `node115-w20-sysroot-mono-390c0c0` |
| PLT32 `RawVecInner::reserve::do_reserve_and_handle` | `0x43bd910` = registered window `node115-coll-w12-43bd910` |
| PLT32 `_Unwind_Resume` (x2) | PLT stub `0x63f0a50`, whose slot carries an `R_X86_64_JUMP_SLOT` for `_Unwind_Resume` |
| GOTPCREL `handle_error` | slot `0x64df498`, RELATIVE `0x141e264` = `node115-std-141e264` |
| GOTPCREL `_rjem_malloc` | slot `0x64df480`, RELATIVE `0x6355830` = `node115-native-w3-tls-0315` (`_rjem_malloc`) |
| GOTPCREL `_rjem_sdallocx` | slot `0x64df4a0`, RELATIVE `0x635de30` = `node115-native-w3-tls-0320` (`_rjem_sdallocx`) |
| GOTPCREL `panic_in_cleanup` (x3) | slot `0x64df4c0`, RELATIVE `0x1680cab` = `node115-std-1680cab` |

## Inferences (not proven)

- The body is the unmodified rustc 1.95.0 `alloc` generic `SpecFromIterNested::from_iter` (TrustedLen path:
  `with_capacity(len)`, one `reserve`, write loop over `IntoIter::next`, then the `IntoIter` drop loop), kept out of
  line by ThinLTO with 16 codegen units. With `codegen-units=1` or without LTO it was inlined into its user during exploration (not recorded by `verify.py`).
- `K` is a 20-byte align-1 key (consistent with a validator address); `V` is a 28-byte, 4-aligned value whose byte at
  +0x18 carries the `Option<(K, V)>` niche (value 2 = `None`) and is followed by three bytes. The stand-in is a
  `repr(C)` struct of six `u32`, a `bool` and three `u8`; the original node types remain **unknown**.
  Plain (non-`repr(C)`) field orders tried during exploration moved the niche byte to +0 or +0x1b and did not match
  (exploration notes only, not recorded by `verify.py`, so not evidence).
- The global allocator is a tikv-jemallocator style wrapper (`_rjem_malloc` when flags are 0, `_rjem_sdallocx` on free).
- `other`/`other2` in `candidate.rs` exist only so that `do_reserve_and_handle` keeps its layout arguments, as the
  shared #115 function does.

## Limits

- Counts for this FDE: raw-equal 0/1, relocation-qualified 1/1. Dependency code; no staking first-party denominator change.
- The CFI instructions of the FDE are not compared; the LSDA is.
- Original source spelling of the caller and the concrete node types are not recovered.
