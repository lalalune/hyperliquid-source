# Central HIP-3 deployment placement (RE-010, #3924)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The full interval 0x29467e0..0x2947ff0 improves from 5,746 to 6,160
raw-equal bytes. All 5,744 bytes outside the 104 compiler fields already
agreed. This adds no window, table, helper or gate credit.

## Method

Use only the compiler build of [the earlier Rust reconstruction](../RE-010-i3924-ad23-hipdeploy/).
Do not import its accepted edges, linked target bytes, target helper
assignments or table address. The text census blanks the deployment
handler before collecting references. The test also zeros the full
interval in a private image before each inference step. After prediction,
compare the entire result with the pinned FDE.

- **Two PC32 fields.** Scan aligned .rodata positions for a unique
  base satisfying all 25 Rust addends. One symbol covers both adjacent
  jump tables. The second reference uses addend 68, advancing 72 bytes.
- **67 GOT fields and three unwind calls.** Match registry symbols to
  complete raw-equal function windows and unique relative slots, and
  resolve memcpy and the unwind stub from the ELF import tables. The
  external allocation failure wrapper uses the same slot as handle_error.
- **32 other direct calls.** The object names 21 helpers. Peer calls and
  tail jumps bind shared routines, including the string/string tree and
  ring clones, the 32-byte vector clone and two cleanup routines.
  Repeated peer sites must agree. For private routines, remove destinations
  of possible E8 or E9 references anywhere in the remaining .text.
  Keep a result only when its selection rule has exactly one candidate.
  The absence of a raw byte pattern is an empirical exclusion rule and
  does not imply unique ownership or lack of indirect calls.

Four unreferenced 69-byte tree shims agree with the compiler shape.
The displacement of the child array in the nested subtree operation
distinguishes the four cases. The assignment of the 0x1c8 displacement
to the modeled integer map is a layout hypothesis. It does not establish
the original integer width. Ring clones use full shape comparisons or
the 40-byte allocation limit. Two vector copy loops are checked for
their stride and their malloc and memcpy slots. The 353-byte vector
clone calls the same price-map clone as two external witnesses. The
dispatcher is the only unreferenced 23,689-byte FDE, the extent reported
by [the asset dispatch study](../RE-007-i3920-register-asset-dispatch/).

## Limits and replay

These role and size choices were developed from #115 evidence. This is
a target-assisted placement experiment, not a blind prediction or an
independent whole-program link. Only 11 of the 21 modeled helpers match
over their full bodies outside their own fields. The others are role
bindings. This reuses stored compiler outputs and runs no captured code.

With the pinned artifact available as data, run from the repository root

```sh
python3 -B research/work-items/RE-010-i3924-hipdeploy-relocation-fields/verify.py
python3 -B tools/run_tests.py tests --only tests/test_hipdeploy_placement_115.py
```
