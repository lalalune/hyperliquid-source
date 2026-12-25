# RE-002 #11388: what partition reproduces the fused `Pooled` drop at `0x2a9a390`?

- Component ID: `foundation` (z_forks `hyper-fork`, RR-02 open FDE list)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `79f52794432` (the log records the full hash)
- Claim status: observation for the target disassembly and every build result below. The
  partition mechanism is an inference and is listed as one.
- Scope: the single FDE `0x2a9a390..0x2a9a9d0` (1,600 B), the first entry of the
  [14-FDE ledger](../RE-002-i11388-remaining-14-fdes/README.md). There is **no byte match, no
  registry window and no gate change.** The other 13 FDEs are out of scope.

The ledger's reason for this FDE was "ThinLTO fuses the already-matched `Drop::drop` (`0x171f2a0`)
into the already-matched drop glue (`0x16b6980`)". This study tests which compiler partition
produces that fusion, and what still differs after it.

## Target observations

- `0x2a9a390` is `drop_in_place::<Pooled<PoolClient<Body>>>`. The `Pooled` `Drop::drop` body
  (hyper 0.14.16 `client/pool.rs:524-543`) is inlined into it, the trace Location is
  `pool.rs:538:17`, and the target has 362 instructions. It is the only copy in its crate, with
  23 direct calls from 12 FDEs (`0x2aa47e0`, `0x2b0cc50` ×9, `0x2b77710` ×3, ...).
- The key clone `(Scheme, Authority)::clone` is inlined, and the `Box<ByteStr>` allocation stays a
  call with no size argument (`0x2a9a6c0: call 0x2cc9d60`).
- `PoolInner::put` is `0x2b0b1c0` (6,793 B, the ledger FDE `pool.rs:326-358`). The glue calls it
  with `&pool` as a pointer to a stack slot (`0x2a9a75e: lea 0x10(%rsp),%rcx`), so the
  parameter was **not** promoted. The only other caller, `0x2b46067` in the `connect_to`
  async block `0x2b43290` (`client.rs:484:47`), passes `lea 0x108(%r14),%rcx`.
- `drop_in_place::<Scheme>` `0x2ab1c70` **was** promoted: all 13 calls pass the tag in `edi` and
  the box in `rsi`. Its callers are the glue, `put`, `retryably_send_request` `0x2b0cc50`, the
  async block `0x2b43290` and `connecting` `0x2b0a820`, among others. `drop_in_place::<WeakOpt<..>>`
  `0x2aa8830` is promoted in the same way.

## Builds (study.sh)

The harness is the [cg17 hyper-fork emulation](../RE-002-i3922-hyper-fork-cg17-extras/harness)
(its `hyper-fork.patch` and its `Cargo.lock`, plus only the path crate `pc`). The TLS client code
moves into `pc`, whose `drive()` polls it, so the hyper generics are instantiated in a library.
`filler.py` only adds stand-in code that changes CGU sizes (`boxed`: `impl Big for Box<Fill>`,
which lands in the `alloc::boxed` CGU; `module`: free functions). Everything uses rustc/cargo
1.95.0, opt-level 3, overflow checks, ThinLTO and `-C save-temps`, built offline. `compare.py`
compares the post-LTO objects with objdump 2.42. It masks branch and call targets, other hex
numbers of 3 or more digits, and RIP displacements. Registers and stack offsets are compared.

| Config | `pc` partition | Copies | Size | Instr. (target 362) | Equal | Ratio | What differs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| A | non-incremental, 1 CGU | 1 | 1,349 | 308 | 201 | 0.600 | key-clone shim not inlined (cost 380 > 325, remarks) |
| B | non-incremental, 17 CGUs | 7 | 238/250 | 69/73 | 45/49 | 0.21 | `Drop::drop` stays separate (1,335 B) |
| C | non-incremental, 2 CGUs + `boxed` | 1 | 1,563 | 358 | 263 | 0.731 | `put` promoted: `&pool` in a register, frame 0x20 smaller |
| **D** | **incremental, 4 CGUs** | 1 | **1,589** | **362** | **318** | **0.879** | 35 regions; see below |
| E | incremental, 2 CGUs + `module` | 1 | 1,349 | 308 | 201 | 0.600 | all hyper code in one CGU, the same as A |

All five builds use the same derived `Cargo.lock` (`4bb45570...c242`). The raw output is in
[offline.log](offline.log).

Config D matches the target's frame (`sub $0xf8,%rsp`), the stack layout, the unpromoted `&pool`
call into `put`, the promoted `WeakOpt` drop and the duplicated unwind tails. Its 35 regions are:

- **Register assignment** (`r15`/`r13`/`ebp` swapped), which accounts for most regions.
- `t[307:309]`: the target passes `drop_in_place::<Scheme>` scalars. D passes a pointer, because
  in D that glue also has callers outside the module (`retryably_send_request` and
  `<Uri as Clone>::clone` sit in another CGU).
- `t[34:36]`: `cmp $0x1,%dl; jne` in the target, `test %dl,%dl; je` in D.
- `t[41]`: a 16-byte loop-alignment nop that only the target has.

## Inferences, not yet established

1. The fusion requires `Drop::drop` and the one drop-glue copy to share a module, and requires
   `Box::<ByteStr>::new_uninit_in` to be outside it. Configs A, B and C each show one of these
   conditions failing.
2. Under incremental partitioning, drop glue and `Drop::drop` both go to the crate's fallback
   CGU. That reproduces the fused copy and the unpromoted `put` without filler. The target's
   neighbourhood (`0x2a98000..0x2ac8000`) is dense with drop glue of unrelated node types, which
   fits a fallback CGU. The crate that contains `0x2a9a390` may therefore have been built
   incrementally. Making the hyper fork itself incremental (`CARGO_INCREMENTAL=1`, which
   disables MIR inlining in that crate) gave ratio 0.598 in exploratory runs not in this log.
   That points to the fork itself being built non-incrementally.
3. Matching `t[307:309]` needs every `drop_in_place::<Scheme>` caller in the fallback module
   while `put` stays unpromoted. Neither this harness nor the sweep of incremental CGU counts
   1-24 (exploratory, not in this log) produced both at once.

## Reproduce

```sh
p=research/work-items/RE-002-i11388-pooled-drop-partition-study
python3 $p/compare.py --self-test
bash $p/study.sh                     # about 3 minutes, writes work/pooled-drop-study
python3 -m unittest -v tests/test_pooled_drop_partition_study_115.py
```

`study.sh` needs the registry sources of hyper 0.14.16 and hyper-tls 0.5.0 in `CARGO_HOME`, the
same as the cg17 packet's `setup.sh`. The self-test rejects a tampered target, a start 16 bytes
into the FDE, and single-instruction substitutions and deletions at positions 0, 100 and 361.

## Next question

Which compilation of the consuming crate places `retryably_send_request`, the async block and
`put` in the fallback module, while `put` still keeps an outside reference? Candidates are the
node crate's real module/CGU sizes under incremental partitioning, or a second connector
instantiation whose code is dead after linking.
