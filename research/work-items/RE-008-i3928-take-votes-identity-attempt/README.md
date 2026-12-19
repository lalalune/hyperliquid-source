# RE-008-i3928: byte-identity attempt on the #115 vote drain 0x3676a30 (negative result)

- Component ID: `staking` (issue #3928). Identity gate stays false; no window is registered.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. The node was
  read as data and never run.
- Source commit / reference commit: started from origin/main `c06caa336b`. Builds use
  `src/node115-base/src/l1_map.rs` as of `59acb350b5` (SHA-256 `92e1b4a9...ac1e2`, read with `git show`).
- Claim status: observation (43 rebuilt variants and their measured shapes); the cause of the remaining
  difference is unresolved.
- Scope: one time-boxed (about 45 minutes) attempt to rebuild the jail-vote drain `0x3676a30..0x3676c32`
  (514 B, complete FDE, sole caller `0x3c3c7cc` in the jailing body) byte for byte. It continues
  [RE-008-staking-take-votes-3676a30](../RE-008-staking-take-votes-3676a30/README.md), whose probe is the
  `p0` variant here and whose "next test" asked whether a different temporary arrangement reproduces the
  target's stack allocation. Out of scope: the callees (four already match in that packet) and the drain's
  LSDA.

## Evidence

Target facts, checked by `verify.py` from the pinned bytes (capstone disassembly of the FDE extent):

| Offset | Instruction | Meaning |
| --- | --- | --- |
| `0x07` | `sub rsp, 0xb8` | 184-byte frame |
| `0x3d`, `0x4f`, `0x57` | stores to `rsp+0x90`, `+0x80`, `+0x70` | 40-byte copy of the removed outer row (never read again) |
| `0xa5`, `0xad` | stores to `rsp+0x80`, `+0x70` | 32-byte save of the vote map taken from the inner row |
| `0x156` | `movaps xmm0, [rsp+0x70]` | vote map reloaded to the out pointer |
| `0x1e2` | `lea rdi, [rsp+0x70]` | unwind drop of the saved vote map (`0x36cdf70`) |
| `0x12b` | `lea r14, [rsp+0xa0]` | dying-iterator handle written by `0x390feb0` |

So in #115 the dead 40-byte row copy and the saved vote map share one stack slot at `rsp+0x70`.

## Implementation and comparison

[verify.py](verify.py) applies 43 source edits to the prior packet's `probe.rs` (SHA-256 pinned in
[variants.json](variants.json)): `?` versus `match`/`let else`/`if let`, partial move versus destructuring,
inner blocks, named and unnamed set bindings, explicit `drop`, in-place `&mut row.0`, closures, and helper
functions inlined by the MIR inliner, plus 4 row types (a second row field `Seq(u64)` that is not
`Copy`, a tuple struct, a named struct, and `Seq` with destructuring). Each variant is built with the prior packet's flags (rustc 1.95.0
`59807616e`, `--edition=2024 --crate-type=cdylib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
-Clto=thin`, tikv-jemallocator 0.6.0 from the wave 2 lock, offline). `p0` is built twice with equal bytes.

| Family (variants) | Size | Frame | Row copy / vote save slots | Handle | Raw equal | Equal or in a relocation field |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| partial move `let row = ...?; row.0` and equivalents (p0 q3 r5 s1 s4 s7 t2 t3 u1 u7 v3), same body with the row types w1 w2 w3 | 514 | `0xd8` | `0xb0` / `0x70` | `0x98` | 249 | 296 |
| row copy elided: `?.0`, destructuring, inner block (p1 p3 q1 q2 r1 s2 s5 t4 u3 v1 v2 w4) | 482 | `0xa8` | none / `0x70` | `0x90` | 72 | 127 |
| in-place `&mut row.0` (r4 v4 v5) | 498 | `0xa8` | none / `0x70` | `0x90` | 81 | 132 |
| helper returning the inner map (t1 t5) | 521 | `0xb0` | none / `0x70` | `0x10` | 109 | 156 |
| others (p2 p4 p5 q4 q5 r2 r3 r6 s6 u5 u6 u8) | 459..632 | `0xa8`..`0xf8` | various | various | 49..121 | 85..163 |
| **#115 `0x3676a30`** | **514** | **`0xb8`** | **`0x70` / `0x70`** | **`0xa0`** | | |

The 514-byte family has the target's instruction sequence but keeps the row copy in its own slot
(`0xb0`), so the frame is 32 bytes larger and every `rsp` displacement after the first call differs. Every
form that ends the row's storage before the vote map is live (inner block, destructuring, `?.0`) also lets
LLVM delete the copy, which gives 482 bytes. No variant keeps the copy and reuses its slot. The one-line
form `p2` (`t.targets.remove(k)?.0.remove(&())?`) has the target's `0xb8` frame and `0xa0` handle slot but
is 601 bytes with a different body (75 raw-equal bytes).

## Results and limitations

- 43/43 variants built; 0 match. Best: 296/514 bytes equal or inside a relocation field (the prior packet's
  placement with real call targets gives 285/514). No window registered and no gate changed.
- The prior packet's `check.py` now stops at `records changed`: its `records.json` pins the `l1_map.rs`
  digest from before `59acb350b5`. Its byte comparisons still pass. That packet is not edited here.
- Unknown: which source form (or which payload type with a different drop or alignment) makes rustc emit
  the row copy with a storage lifetime that ends before the vote map is saved.
- The row's own type does not change the layout: a non-`Copy` second field, a tuple struct and a named
  struct (w1 to w3) give the same 514-byte, `0xd8`-frame body as p0.
- Next question: does a different inner `Info`/`Set` type or drop path (the inner remove `0x3ce63b0` is
  864 B here against 880 B in #115, so the inner value type is not yet exact) change the MIR storage
  markers so that LLVM stack colouring merges the row and vote slots at `0x70`?

## Reproduce

```sh
p=research/work-items/RE-008-i3928-take-votes-identity-attempt
python3 -B $p/verify.py            # rebuild 43 variants (about 100 s), compare with variants.json
python3 -B $p/verify.py --static   # target facts and source digests only, no rustc
(cd $p && sha256sum -c MANIFEST.sha256)
```

Output of both runs is in [offline.log](offline.log).
