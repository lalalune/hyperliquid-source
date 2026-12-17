# RE-010 node 115 agent-prune retain: 0x3d97260 matches, closure 0x3da7d60 partial (issue 3914)

Target: node 115 (a6e2897c...5301). Static analysis only; the node ELF is never run.

## Result

| Function | FDE | Bytes | Status |
|---|---|---|---|
| Vec<Bucket<Address, Vec<Agent>>>::retain_mut (std, dependency rust-alloc) | 0x3d97260..0x3d973ce | 366 | **matches**: 338/338 non-relocation bytes equal, 7 relocation fields with checked destinations |
| first-party closure of agents.retain (l1-shared) | 0x3da7d60..0x3da8138 | 984 | **partial**: rebuild 991 B, 182 of 256 normalized instructions match in order |

The retain_mut window is newly registered (node115-i3914-agent-prune-retain-mut-3d97260,
research/byte-windows/dep-rust-alloc-02.json), tagged dependency rust-alloc with component
l1-shared as the research allocation only. It is std code and is not first-party credit.
The closure is not registered. Its call from retain_mut is checked only as a call boundary (opaque).
The drop callee 0x3d83c80 passes the same byte check (same). It was already registered in
dep-rust-core-02.json and is not counted again here.

## Observations (target disassembly)

- 0x3be7fc0 (agent maintenance, decoded in earlier runs) calls the IndexMap retain wrapper 0x3ed3100 on
  tracker+0x48 with a two-word closure {&ctx, &mut out}. ctx is a stack pair (r15, r14), the
  second and fourth arguments of 0x3be7fc0. out is an empty BTreeSet.
- 0x3ed3100 calls 0x3d97260 (std retain_mut, 0x38-byte buckets: Vec<Agent> at +0, hash at +0x18, key at +0x20),
  then rebuilds the hash index.
- 0x3d97260 calls the closure 0x3da7d60 per bucket and drops removed buckets via 0x3d83c80.
- 0x3da7d60 calls 0x4716520 (IndexMap/IndexSet get_index_of; its len-1 fast path compares a key at entry+8)
  with (ctx.0, &bucket.key).
  - Found: Vec::retain over the 56-byte agents. An agent is removed when the 12-byte until at +0x18 is non-zero
    (Option<NaiveDateTime> niche) and earlier than *ctx.1. Its 20-byte address (+0x24) is pushed to a local
    Vec<Address> (grow_one via GOT) and its name String is freed. Returns len != 0.
  - Not found: copies every agent address into a new Vec<Address> (with_capacity(len)) and returns false.
  - Both paths then call 0x3d3a760 (vec::IntoIter<Address> fold inserting into out, i.e. inlined
    BTreeSet::extend).

## Inferences (not proven)

- Names (prune, Ctx, active, expired, Tracker, Agent) and the users-set type (IndexSet<Address>) are
  inferred from layout. Agent.until is Option<NaiveDateTime>, from the zero test. The named-approve probe
  (RE-010-node115-agent-named-approve-partial) used a plain NaiveDateTime, which has the same size and layout.

## Closure residue (unknowns)

- The target loads ctx.1 (now) before the get_index_of call and keeps now.secs/now.frac in registers in the
  first retain loop. The rebuild reads them from memory.
- After the found-path loop the target tests cap == isize::MIN (neg; jo) on the removed Vec and skips the
  extend for that value, which looks like an Option<Vec<Address>> niche that LLVM could not fold. Neither
  Option + if let nor .into_iter().flatten() reproduces it (offline.log).

## Replay

    python3 -B research/work-items/RE-010-node115-agent-prune-retain/verify.py

The probe (probe/, rustc 1.95.0, ThinLTO, overflow checks, vendored indexmap 2.7.1 / chrono 0.4.38) is built
twice and must build identically. The probe binary (not the node) runs its own behavior asserts. Every
non-masked byte of the target body is flipped once (stride 7) and must fail the comparison.
