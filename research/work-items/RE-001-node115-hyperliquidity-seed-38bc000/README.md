# RE-001 #3914 · Hyperliquidity seed

Component `l1-shared`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source shape gives `0x38bc000` exactly? The earlier
[probe](../RE-001-i3914-hyperliquidity-seed-probe-38bc000/) had 2,706 bytes and 570 of 589 equal instructions.

| FDE | Bytes | Raw-equal | Equal outside fields |
|---|---:|---:|---:|
| `0x38bc000..0x38bca91` | 2,705 | 2,442 | 2,429/2,429 |

69 relocation fields (276 bytes). The 52-byte exception table is equal too. The fields are left as the
compiler wrote them; no operand is copied from the target into `bodies.bin`.

## Findings

Three changes to the probe source remove its differences:

- **Band test.** It is a closure made at the top of the loop body, before the price limit test. The two limits are
  then read through one element pointer, as the target does at `+0x811`.
- **Order value test.** The product is a checked one that also refuses anything above `u64::MAX / 10`, and a refused
  product counts as `u64::MAX`. The `checked_mul` hint inside it moves the refusal block behind the loop (`+0x8d2`).
- **First and last price.** Both come from small methods of the range without `#[inline]`. The test then keeps the
  form `seto; not; cmp; setb; test; jne` (`+0x5f7`). With `#[inline]` on the methods the length is 2,703 bytes.
  The panic location of the first one is `l1/src/hyperliquidity.rs:360:29`.

## One hint that the target does not show

The market-cap refusal is built by a constructor marked `#[cold]`. Without the mark the length and every instruction
stay the same, but one block (`mov r14, -1; jmp`, `+0xa33`) is placed before the `unwrap` panic instead of after it:
587 of 589 instructions are equal in order. The same mark on the "price is invalid" refusal gives the exact body too.
So the target has some branch weight in this loop, and its real source is not known.

## Harness

`harness/seed.rs` holds the function; `error.rs` is the stand-in for the error type; both come from the probe packet.
Two crates, 16 codegen units, ThinLTO, overflow checks, no Cargo dependencies, no `-Cllvm-args`. The linker is not
run; the object files after ThinLTO are compared.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log), rustc 1.95.0, target `x86_64-unknown-linux-gnu`.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window. After: equal
  length and no difference outside relocation fields. Each of the 2,429 single-bit changes outside the fields is
  rejected. All 21 operands that point at message texts or number constants lead to equal bytes in the node.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-hyperliquidity-seed-38bc000/verify.py
```

The verifier builds twice, compares the function and requires `bodies.bin` and `census.json` to be reproduced.

## Limits

- Only this function is matched. The callees are stand-ins with inferred signatures and differ from the node; there
  is no behaviour test, because the stand-ins do not compute anything.
- The panic locations, the vtable and the two lazy statics are recorded, not compared.
- Names and padding fields are inferred. Equal code does not prove the original source text.
- No gate changes. `identity` stays `false`.

## RE-001 #3914 follow-up on the registry and both lazy cells

The original comparison above leaves data payloads and behavior open.
This follow-up uses the same Linux x86-64 #115 artifact. It preserves the
original harness and stages the changes in [operands.py](operands.py).

### The 20 data references

[The compiler output](operand-bodies.json) retains the unrelocated bytes,
relocation intervals and frame digests. All 69 relocation kinds, addends
and destinations reproduce the original census, and the 2,705-byte object
body remains unchanged. The new [data comparison](operands.tsv) follows
the 20 fields whose payloads were missing in the five-component audit.
It includes the addends for loads of the two Once state words.

* At `0x64fd958` the 88-byte LazyLock contains an 80-byte value. The
  initial callback `0x3d25c00` writes two empty small maps and two zero
  words. Using the earlier large BTreeMap stand-in produced 48 bytes.
  Using a two-word tail array changed store order. Separate scalars
  produce all 50 bytes exactly. This agrees with the
  [spot default packet](../RE-004-node115-defaults-and-chain-next/README.md).
  Only the first map's balance use is established here.
* The two methods at each of `0x63fe250` and `0x6476b20` match outside
  their three relocation fields each. Those 12 nested targets remain
  open. All six compared functions including the seed and default have
  matching unwind records.
* The 32-byte cell at `0x64f01c0` points to `0x1568de0`. The seed
  harness produces a six-byte stand-in. The [foundation build](../RE-006-node115-transport-4of4-dec24-build-mode-initializer/README.md)
  reproduces 2,364 bytes after independent placement. Its near-reference
  assumptions still apply. These are separate compilations.
* Source path, line and column constraints for spot_meta.rs and
  hyperliquidity.rs come from the target. The staged split reproduces
  the file-name slices and position words, including both bounds failures
  and the first-price unwrap. The Once locations use the compiler's
  own standard library source paths.

### From request to insertion

[registry.py](registry.py) interprets the complete seed entry point with
the existing x86_115 machine. Neither the capture nor the built program
is launched. Across 82 first calls the [paths](registry-paths.tsv) include
23 distinct FDE starts and 1,506,030 interpreted instructions.
The balance and supply lookups, small-map searches, Once path for the
default user, decimal conversion, ceil, round, ladder, tick, both cap
checks, cost and registry insert run from target bytes. The build-mode
cell starts warm with an empty string. Only allocation and libc memory
operations use tracker runtime hooks. Each case has a fresh registry
with four preallocated ring slots. The default user cell stays warm
after the first lookup, even when that lookup returns an existing user.

The [results](registry.tsv) cover 39 successful calls including 11 empty
seeds, and 43 refusals with unchanged context, registry and live buffers.
The insert moves the head to slot 3. Empty seeds store the absent range
marker 2^63 while still claiming the key. A populated range has 24 bytes
per level, zero initial option tag and price at +16. It retains the order
size. Success writes the requested starting price at context +0x108.
Retrying all 39 successful calls with a different price rejects the
existing spot before account lookup and leaves both writes unchanged.

For 1,500 levels, base scale 1,000 and starting price 1,000,000, the
non-exempt TEST row passes with supply 1,300,000,000,000 and fails with
one more unit. At the end price the product overflows u64 and the helper
divides supply before multiplying. The ten-level reference costs 506,804,150.
Changing JA to JAE at `0x38bc94a` rejects that exact cap. Changing the store
displacement at `0x38bc668` writes the correct value to the wrong word.

[SeedRegistry](../../../src/l1-shared/src/hyperliquidity/registry.rs)
takes resolved balance and metadata inputs with validated exponents.
It represents the logical mapping by a BTreeMap and omits the initially
empty per-level order slots. The [Rust test](../../../src/l1-shared/tests/seed_registry_115.rs)
compares every price, cost, refusal, context word and retry. Concurrency,
nonempty registry insertion, large-map conversion, subsequent order
management, native allocation layout and whole-component identity remain
outside this comparison. No new window or gate credit.

### Reproduction

[Offline results](registry.log) include the separate build-mode check.
Run from the repository root with rustc 1.95.0 and offline dependencies.

```sh
p=research/work-items/RE-001-node115-hyperliquidity-seed-38bc000
python3 -B research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-initializer/verify.py --self-test --rebuild
python3 -B "$p/operands.py"
python3 -B "$p/registry.py"
python3 -B -m unittest discover -v -s tests -p test_l1_shared_hyperliquidity_seed_38bc000_115.py
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir "$PWD/work/seed-rust"
```
