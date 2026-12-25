# RE-007: relocation-qualified rebuild of the #115 median 0x452aec0

- Component ID: risk (task RE-007, acceptance issue #3916; the median used by the oracle price
  computation 0x38b97a0, see [price-compute packet](../RE-007-i3916-risk-oracle-price-compute/README.md)).
- Target release and full SHA-256: Linux x86-64 hl-node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: independently authored Rust (MIT) in [src/node115-risk-median](../../../src/node115-risk-median/).
- Claim status: observation (relocation-qualified comparison of one complete FDE). Not raw byte
  identity; the source shape and the name `median` are inferences.
- Scope: the median FDE 0x452aec0..0x452b014 (340 B). `records.json` is shaped for registry window
  `node115-risk-median-452aec0` (risk, first-party), but the window is **not registered yet** (see
  Results). Its stable-sort callee 0x36eeba0 (277 B) is
  compared by instruction only as a cross-check; it is registered elsewhere as
  `node115-coll-w12-36eeba0` and nothing is claimed for it here.

## Reproduce

```sh
python3 research/work-items/RE-007-i3916-risk-median-rebuild/verify.py            # committed bodies, seconds
python3 research/work-items/RE-007-i3916-risk-median-rebuild/verify.py --rebuild  # also rebuild (1-2 min)
cd src/node115-risk-median && cargo +1.95.0 test --offline --locked -p median     # behaviour tests
```

rustc/cargo 1.95.0, offline and `--locked`, no downloads (vendored jemalloc, libc, cc, shlex and
find-msvc-tools paths from other src crates). Profile as in
[src/node115-risk-rank-scan](../../../src/node115-risk-rank-scan/): ThinLTO, 14 codegen units for
workspace crates and 256 for dependencies, overflow checks, `tikv-jemallocator 0.6.0` as global
allocator, plus `-C symbol-mangling-version=v0 -C save-temps`. Output goes to
`work/target-median-rebuild`. `--write` regenerates `bodies.bin` and `records.json` from the
rebuild. Raw output of a clean (empty target dir) rebuild is in `offline.log`. No node process
is executed.

## Evidence

Source shape (`src/node115-risk-median/median/lib.rs`): `to_vec`, `sort_by(Ord::cmp)` (stable),
empty check after sorting returning 0, `v[n/2]` for odd `n`, and
`v.get(n/2 - 1).map(|a| a.midpoint(v[n/2]))` (0 on the unreachable miss) for even `n`.

The variants rejected in the first attempt (commit "rebuild the #115 median 0x452aec0: 99/99
instructions equal"): `sort_unstable()` and `sort_unstable_by` (ipnsort callee instead of
driftsort_main), empty check before `to_vec` (325 B), explicit `(a & b) + ((a ^ b) >> 1)` (341 B),
`b` loaded after `get` (6 instructions differ).

**Crate placement resolves the last difference.** With the median in the binary crate the rebuild
had 99/99 equal instructions but 339 B: rustc called the sort instance directly (`e8`, PLT32),
while #115 calls it through GOT slot 0x64e91d0 (`ff 15`, RELATIVE 0x36eeba0). Moving the function
into a library crate (`median`) makes rustc emit `call *driftsort_main@GOTPCREL(%rip)` (the
instance is a non-local declaration of a PIE at the call site), which the linker leaves
unrelaxed, as in #115. The result is 340 B.

Relocations (from the post-LTO object `median.*-cgu.05`, offsets from the function start): six
`R_X86_64_GOTPCREL` call fields (+0x23 `_rjem_malloc`, +0x3e `memcpy`, +0x70 and +0x148
`_rjem_sdallocx`, +0xe6 `alloc::raw_vec::handle_error`, +0xf7 `driftsort_main<u64, sort_by<Ord::cmp>>`)
and one `R_X86_64_PLT32` (+0x150 `_Unwind_Resume`). In the target, the six `ff 15` calls are at
exactly those field offsets, each slot is a .rela.dyn slot, and slot 0x64e91d0 holds 0x36eeba0.

## Implementation and comparison (verify.py)

| FDE | Target | Rebuilt | Raw-equal | Relocation bytes | Non-relocation equal | Result |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| median 0x452aec0 | 340 B | 340 B | 312 | 28 | 312 / 312 | relocation-qualified |
| driftsort_main 0x36eeba0 (cross-check) | 277 B | 277 B | n/a | n/a | 77 / 77 instructions | not claimed |

The comparison is `tools/byte_progress.compare`, the same check `make catalogue-check` runs on
registered windows. `--rebuild` also requires the fresh build to equal `bodies.bin` outside the relocation
fields (the link address of the rebuild moves when other linked code changes: a rebuild on a later
main moved 14 displacement bytes) and to have the same relocation fields as `records.json`, and
compares instructions
(relocation fields masked, branches as instruction indices): 0 differences in 99.

Negative controls (all 8 rejected): a flipped rebuilt byte at +0x0, +0xa8 and +0x14f; one
relocation record dropped; the first relocation field shifted by one byte; the body against
driftsort_main 0x36eeba0; the body against the next FDE 0x452b020; and the binary-crate shape
(direct `e8` sort call, 339 B).

Behaviour tests (`median/lib.rs`, 4 tests): empty input 0, odd lengths take the middle of a sorted
copy, even lengths give the floor midpoint without overflow (`[MAX, MAX-1]` gives `MAX-1`), and the
input slice is unchanged.

## Results and limitations

- 1 / 1 complete FDE relocation-qualified, 340 target bytes, 312 raw-equal, 0 non-relocation
  differences, 8 negative controls rejected. Not registered: pinning `records.json` and
  `bodies.bin` needs an `evidence_sha256` entry in `research/byte-windows.json`, and that index is
  already over the 8,000,000-byte limit for files in a lane PR (8,231,230 B on main on 2026-12-23).
  The window row (risk, first-party, relocations pointer `records/0/relocations`) can be added once
  the index is split or the limit raised. No progress gate is requested.
- Not raw-equal: the 28 relocation bytes are masked (GOT slot displacements and one PLT32 call).
- Inferred, not observed: that the original median is in a library crate. The observed fact is
  only that a library-crate placement reproduces the GOT call; the original crate and module are
  unknown.
- Next question: other #115 first-party functions call same-component code through the GOT (e.g.
  0x2d193f0 calls 0x38b97a0 through slot 0x64e8088). Rebuilds of those callers should also place
  callee and caller in library crates before comparing call encodings.
