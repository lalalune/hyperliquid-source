# RE-010 #3919: rayon collector of the ReassessFees rows 0x231f240 (913 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, parsed as data, never executed.
- Window: `0x231f240..0x231f5d1`, 913 B, a complete `.eh_frame` FDE.
- Owner: rayon 1.10.0 generic code, dependency `vendored-crates`, instantiated for the rows of its only
  caller, `ReassessFees` central at 0x2d55bf0 with the call at 0x2d55c13 (window
  `node115-reassess-central-2d55bf0`, component action-dispatch). owners.tsv lists it as lead `sysroot:core`
  only through the accum.rs panic Location. It is attributed to action-dispatch here with the dependency tag,
  not as first-party credit.
- Toolchain: rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, 2 codegen units, `-inline-threshold=350`.
  Every crate in `harness/Cargo.lock` is a path dependency on sources already in this repository.

## Observations

- 0x231f240 has the same instructions as 0x231eb90, matched in
  `research/work-items/RE-009-i3910-storage-dec24-par-collect`, except in the drop of the inner vector:
  `imul rsi,rax,0x98` where 0x231eb90 has `shl rsi,4`, and a shorter loop nop. The inner element is
  therefore 152 bytes with align 8, not 16 bytes.
- `harness/` is the harness of that packet with one change: `Pairs` is a 20-byte key with a `Vec<[u64; 19]>`
  instead of a `Vec<[u64; 2]>`. The rebuilt `collect_extended` is 913 B; 841/841 bytes outside the 18
  relocation fields are equal, see `offline.log`.
- Every destination is read from #115 and checked: bridge helper 0x29fada0, row-vector drop 0x22feab0 with
  stride 0x30 and inner stride 0x98, `LinkedList` drop 0x2e4ba50, reserve 0x231e050, `call_once` 0x5bbd780,
  the `global_registry`, jemalloc, panic and memcpy GOT slots, and the overflow panic Location
  `library/core/src/iter/traits/accum.rs:204:1`.
- Controls, all rejected in `offline.log`: no other `LinkedList` users, so no out-of-line collector; eight
  codegen units, 929 B; eight one-bit corruptions; a relocation shifted by one byte; and the bridge 0x29fc240
  of the 16-byte twin 0x231eb90 in place of 0x29fada0.

## Inferences and build devices

- The `lists` and `collects` modules and `-inline-threshold=350` are the build devices of the storage packet,
  unchanged; they are not recovered code. `Row`, `Item`, `Pairs` and `Entry` are layout stand-ins. The names
  and meaning of the 152-byte record and of the filter callback are not recovered.

## Not matched here

The bridge helper 0x29fada0 and the drops are callees only. The body is unlinked: destinations are checked,
not placed. Unwind tables are not compared. No gate changes.

## Reproduce

    p=research/work-items/RE-010-i3919-reassess-fees-par-collect
    python3 -B $p/verify.py --self-test --rebuild
    python3 -m unittest tests/test_exchange_i3919_reassess_fees_par_collect_115.py

`--rebuild` makes two offline cargo builds in separate target directories, each under its own empty
`CARGO_HOME`, and requires identical output; two build controls must not match. `offline.log` is one run.
