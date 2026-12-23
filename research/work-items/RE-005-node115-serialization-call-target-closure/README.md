# RE-005: call targets of the 192 serialization codecs in node #115, and their compare state

- Component: `serialization` (issue #3929). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the component's call targets as well as its functions. Which functions do
  the 192 counted serialization functions reach, and is each of them compared?
- Claim status: observation (edges decoded from the ELF; registry and generated catalogue lookups). No window,
  gate or denominator changes.

## Method

The counted set is every row of the
[codec-closure inventory](../RE-005-node115-serialization-codec-closure/README.md) whose owner is
`serialization` (192 functions, 101,429 B; all raw-equal on main when this packet was written).
[calltargets.py](calltargets.py) takes their instructions from RE-001 `decode.load()` (capstone) and records an
edge for a direct call, a direct jump that leaves the function, a RIP-relative `lea` of a function start, and a
RIP-relative operand inside `.got`. A `.got` slot is resolved through `.rela.dyn`: an `R_X86_64_RELATIVE` addend
that is a function start is a `got` edge; an `R_X86_64_GLOB_DAT` slot names a dynamic import. Each distinct
target is a row of [targets.tsv](targets.tsv) (`counted`, `registered` with the window's component and
dependency, or `unregistered` with the RE-001 owners row) and carries `compare_state`, the best state of a
window with exactly that FDE extent in the generated `research/catalogue/byte-coverage.json`. Every GOT use is a
row of [got.tsv](got.tsv).

[verify.py](verify.py) decodes the same 192 extents again with GNU objdump and resolves `.got` with `readelf -r`
(no capstone, no pyelftools). It requires the same targets, caller counts, target sizes, GOT uses and slot
relocations. Three negative controls (drop the only caller of a target, move a target by one byte, drop one
GOT slot) are each detected. Every number below is in [offline.log](offline.log).

## Result

- 1,215 call, jump, `lea` and GOT sites (783 call, 2 jmp, 26 lea, 404 got); 841 distinct caller-target pairs;
  333 distinct targets.
- 149 targets are counted serialization functions (77,989 B). The other 184 (73,174 B) all have a registered
  window. **No target is unregistered.**
- `.got`: the codecs use 44 slots at 451 sites. 42 slots are `R_X86_64_RELATIVE` to a function start (each
  such target is in the table above); 2 are `R_X86_64_GLOB_DAT` imports, `memcpy` and `memcmp` from glibc. This
  closes the 44 `.got` destinations left open by the
  [data-references inventory](../RE-005-node115-serialization-data-references/README.md): they are code
  pointers and imports, not data objects.
- Compare state (rerun 2026-12-23): 277 targets raw-equal, **56 relocation-only** (16,249 B), none differing or
  uncompared. The first run (2026-12-22) had 271 and 62; six targets became raw-equal through other packets since.

The 56 relocation-only targets by window owner:

| Window component / dependency | Targets | Bytes |
| --- | ---: | ---: |
| consensus | 19 | 6,241 |
| foundation/rust-core | 17 | 4,241 |
| foundation/rust-alloc | 9 | 3,091 |
| consensus/rust-alloc | 3 | 543 |
| abci | 2 | 594 |
| foundation/vendored-crates | 2 | 533 |
| node-runtime | 1 | 457 |
| consensus/vendored-crates | 1 | 340 |
| transport/rust-core | 1 | 166 |
| foundation | 1 | 43 |

Their addresses are `not_raw_equal` in [summary.json](summary.json).

## What this means for the gate

- Observation: every function the serialization codecs reach has a window, and every window in the counted set
  is raw-equal. The call fields of the 192 codecs therefore point only at compared code.
- Open: 56 targets are equal only outside relocation fields. None is registered under `serialization` any more
  (`0x24e8860`, 536 B, is raw-equal now); all belong to other components' windows.
- Vtable and callback slots: [vtables.py](vtables.py) reads the 16 registered data objects that hold the 27
  `.data.rel.ro` destinations. They have 18 `R_X86_64_RELATIVE` slots that point at function starts (17
  distinct targets: 3 counted codecs and 14 other registered windows, all raw-equal) and 25 that point into
  `.rodata`. The targets are in [vtable-targets.tsv](vtable-targets.tsv).
- Not covered here: indirect calls through registers whose pointer comes from elsewhere, and unwind records
  (see [RE-005-node115-serialization-unwind-records](../RE-005-node115-serialization-unwind-records/README.md)).

Reproduce: `python3 -B research/work-items/RE-005-node115-serialization-call-target-closure/calltargets.py`
then `verify.py` in the same directory (needs pyelftools, binutils and the LFS objects; about 3 minutes).
