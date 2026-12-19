# RE-007: rebuild attempt of the #115 median 0x452aec0 (99/99 instructions; one call encoding differs)

- Component ID: risk (task RE-007, acceptance issue #3916; the median used by the oracle price
  computation 0x38b97a0, see [price-compute packet](../RE-007-i3916-risk-oracle-price-compute/README.md)).
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (comparison of a rebuild with two complete FDEs). This is **not
  byte identity**, and no window is registered. The source shape is an inference.
- Scope: the median FDE 0x452aec0..0x452b014 (340 B). Its stable-sort callee 0x36eeba0 (277 B)
  is compared only as a cross-check; it is already registered as `node115-coll-w12-36eeba0`,
  and nothing is claimed for it here.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-median-rebuild/verify.py
```

rustc/cargo 1.95.0, offline and `--locked`. `recon/` uses the same profile as
[src/node115-risk-rank-scan](../../../src/node115-risk-rank-scan/): ThinLTO, 14 codegen units for
the crate and 256 for dependencies, overflow checks, and the vendored `tikv-jemallocator 0.6.0`
as global allocator. The build adds `-C symbol-mangling-version=v0 -C save-temps`. Output goes to
`work/target-median-rebuild`. Raw output is in `offline.log`. No node process is executed.

## Source shape (`recon/main.rs`)

```rust
let mut v = xs.to_vec();
v.sort_by(Ord::cmp);
let n = v.len();
if n == 0 { return 0; }
if n % 2 == 1 { v[n / 2] } else {
    let b = v[n / 2];
    match v.get(n / 2 - 1) { Some(&a) => a.midpoint(b), None => 0 }
}
```

The variants tried along the way are listed here (all built and compared; the script was
transient):

- `sort_unstable()`: wrong callee (ipnsort), and the comparator is reached through a different
  number of indirections.
- `sort_unstable_by`: ipnsort again. 0x36eeba0 is `driftsort_main`: a 4 KiB stack buffer,
  `min(len, 1_000_000)`, and eager sort at `len < 0x41`.
- Empty check before `to_vec`: 325 B, and the dealloc size is kept in a different register.
- Explicit `(a & b) + ((a ^ b) >> 1)`: 341 B.
- `b` loaded after `get`: the even path loads in the other order (6 instructions differ).

The target therefore sorts a copy with a stable sort and checks for an empty slice after
sorting. It returns 0 for an empty input, `v[n/2]` for odd `n`, and the overflow-free floor
midpoint of the middle pair for even `n`. The unreachable `get` miss also yields 0.

## Result (verify.py)

| FDE | Target | Rebuilt | Instructions | Instruction differences | Raw-equal bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| median 0x452aec0 | 340 B | 339 B | 99 / 99 | 0 | 234 |
| driftsort_main 0x36eeba0 (cross-check, registered elsewhere) | 277 B | 277 B | 77 / 77 | 0 | 247 |

Comparison rule:

- Relocation fields (rip-relative displacements, call targets) are masked.
- Relative branches must reach the same instruction index.
- Every other instruction must be byte-identical.

**The one encoding difference** is the median's call of the sort. The target calls it
indirectly: `ff 15`, through GOT slot 0x64e91d0, which holds the RELATIVE value 0x36eeba0. The
rebuild calls it directly with `e8` and an `R_X86_64_PLT32` relocation in the post-LTO object
`cgu.07`, because the instance is a hidden symbol of the same crate. That byte shortens the
rebuild by one and shifts the displacements of the jumps that cross it. All other 6 calls match
in encoding (5 GOT calls: `_rjem_malloc`, `memcpy`, two `_rjem_sdallocx`, `handle_error`; 1
direct call to `_Unwind_Resume`). The driftsort cross-check matches the encodings of all 8 of its
calls.

**Controls:** a flipped non-relocation byte in each target copy is detected (0x452aed2,
0x36eebb2), and the median compared with the 0x36eeba0 FDE differs.

## Open question and next step

Why does #115 reach a same-crate generic instance through the GOT? Other #115 functions do the
same: 0x2d193f0 calls 0x38b97a0 through slot 0x64e8088. The next step is to find which build
setting gives an indirect call to an instance in another CGU or crate. Candidates are the
instance living in an upstream crate (shared generics), or a link without GOTPCRELX relaxation.
Then rerun `verify.py` and register 0x452aec0 only if it is relocation-qualified.
