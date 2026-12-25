# RE-002: rayon bridge helpers of four parallel for_each passes (0x29f89a0, 0x29f8f40, 0x29fb4b0, 0x29f9b70, 0x29fa7c0)

- Component ID: exchange and foundation; dependency: vendored-crates (rayon 1.10.0, rayon-core 1.12.1, indexmap 2.7.1). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Source: [harness/](harness), independently authored (MIT). Base commit: `6f79356643`.
- Claim status: observation for bytes, unwind programs, constants, panic locations and call destinations; inference for type names.
- Scope: static comparison. The node and the harness are not run. No gate is requested.

## Result

Five complete functions (2,271 bytes, 2,036 equal without masking) equal what rustc 1.95.0 emits for the harness, outside relocation
fields. Every field resolves in the node.

| Node function | Bytes | Compiled function |
| --- | ---: | --- |
| `0x29f89a0` | 531 | `helper<IterMutProducer<Owner>, FlatMapConsumer<ForEachConsumer<F>, G>>` |
| `0x29f8f40` | 423 | `helper<IterMutProducer<Row>, ForEachConsumer<F>>`, called by the fold of `0x29f89a0` |
| `0x29fb4b0` | 423 | the same over one slice of rows, called by `0x2bdf8f0` |
| `0x29f9b70` | 447 | `helper<IterProducer<Bucket<u64, u64>>, MapConsumer<ForEachConsumer<F>, Bucket::refs>>`, called by `0x23d4790` |
| `0x29fa7c0` | 447 | the same, called by `0x23d76c0` |

`0x29f8f40` and `0x29fb4b0` were two of the partial rows of the issue (`RE-002-i11389-p12-rayon-slice-helper`, 353 of 376 bytes outside
relocations). They are now equal and replace those rows; each new window keeps the old one as `prior_candidate`.

## What the node code shows

- **The passes take the rows by mutable reference.** The panic location that `0x29f89a0`, `0x29f8f40` and `0x29fb4b0` load (`0x6453188`) is
  `rayon/src/slice/mod.rs:984:40`, `IterMutProducer::split_at`. The two map helpers load line 843 (`0x6453040`), `IterProducer::split_at`.
  The old candidate was built from `par_iter()`. Its bytes cannot show that, because the location is a relocated constant.
- **The nested pass is one iterator chain,** `par_iter_mut().flat_map(|o| o.rows.par_iter_mut()).for_each(f)`: the consumer of `0x29f89a0` has two
  words, and only the first is handed to the inner helper. A `for_each` inside a `for_each`, as in the old candidate, has one word.
- Owners are 0x200 bytes with a vector of rows at 0. Rows are 0x120 bytes. The map entries are 24 bytes and the closure gets
  references to +8 and +0x10.

## The remaining difference of the old candidate

The old candidate kept the closure slot of the fold in the stack slot of the join context; the node keeps it with `mid`. This depends on where rustc
compiles the generic library code. The harness gives `Vec`, `slice::Iter`, `vec::IntoIter` and `ParIter` units of their own weight
([weight.rs](harness/src/weight.rs), the method of `RE-002-node115-rayon-collect-joins`) and uses 2 units. With any one of the four weights left
out, none of the five functions is equal. Unit count and weights are build devices, not claims about the node.

## Limits

- `F`, `G`, `Row`, `Owner` and `Ctx` are stand-ins. The closure bodies `0x2425d20`, `0x2425870`, `0x24261d0` and `0x24269b0` are first-party code
  and are not compared. `records.json` (`referents`) says for each callee whether its compiled body equals the node's too: 14 do; the join
  closures and the closure bodies do not in this build. The five join closures are registered from other packets.
- One compiled body fits both map helpers, so it does not separate their closures.
- crossbeam-deque is the copy in `RE-002-node115-rayon-bridge-jobs`; all other sources are vendored in `src/`.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (no network needed):

```sh
python3 -B research/work-items/RE-002-i11389-rayon-for-each-helpers/verify.py                       # replay the stored bodies
python3 -B research/work-items/RE-002-i11389-rayon-for-each-helpers/verify.py --rebuild --controls  # build again, corrupted inputs
python3 -m unittest tests.test_rayon_for_each_helpers_115
```

`verify.py` is the verifier of `RE-002-node115-rayon-collect-joins`, unchanged. [offline.log](offline.log) is the output of the second command.

Next: the filter and collect helpers `0x29f8bc0` and `0x29fb660` (883 bytes each) over 0x70-byte rows, which are still open.
