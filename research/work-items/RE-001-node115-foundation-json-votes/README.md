# RE-001 #3906 · Three vote maps with different element cleanup

**Comparison only, zero additional registry entries.** Main
0f2f8fb429 registered the remaining visitors while this work was
in progress. The [L1Map packet](../RE-001-node115-foundation-l1-map-serde-visitors/)
lists layout alternatives. This packet tests the assignments against
specific caller and helper edges. Do not register these windows.

The earlier packet uses `ValueState<CValidator, CValidator, ()>`
as the representative for all three, plus 0x375cb50. Its CValidator
wraps a 20-byte Address. Of these three, only the Members pair
cleanup has two 20-byte deallocation strides. This narrows the
assignment without establishing the concrete Rust names.

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree d70acd3bbd. Can the other 615-byte object readers be
distinguished from [0x375cb50](../RE-001-node115-foundation-json-nested/)
using the field paths and the destructors for failed insertions?

## Observations

All coordinates are ELF virtual addresses. Each end is exclusive.
The callers have a direct call at +0x232. Each visitor loads the
duplicate-key string at 0x79dce8 and calls 0x3f47e00 for its key.
Three different GOT slots resolve to 0x43bbb80 for growth (64 B, align 8).

| Visitor | End | FDE | LSDA | Caller | Value seed | Field reader |
|---|---|---|---|---|---|---|
| 0x373c8f0 | 0x373cb57 | 0x12049fc | 0x2c3a74 | 0x3cb1510 | 0x3f49340 | 0x4035850 |
| 0x3742b30 | 0x3742d97 | 0x120532c | 0x2c3ee8 | 0x3caeab0 | 0x3f48a40 | 0x40c3180 |
| 0x374ace0 | 0x374af47 | 0x12060a0 | 0x2c45c0 | 0x3c9c060 | 0x3f49f40 | 0x411e5d0 |

The field readers reference `vks` and `hvs` at 0x7c4cc6 and 0x7c4cc9.
Direct edges are checked in replay.py. The first reader leads to
0x3722e70 and 0x3752080. The second reaches 0x3734ee0 through the same
helper for both fields. The third reaches 0x374d230 and calls a reader
at 0x3cb0dd0 that invokes 0x430a870. These are selected edges only.

| Probe | Build | Pair cleanup | Two flat storage strides | Vector cleanup |
|---|---|---|---|---|
| Signed | 0x3cb3f00 | 0x36d3780 | 104 and 72 | 0x36d6070 |
| Members | 0x3cb80c0 | 0x36d2cb0 | 20 and 20 | 0x36d57f0 |
| Hashes | 0x3cb7870 | 0x36d18e0 | 32 and no second free | 0x36d4e10 |

The first pair cleanup multiplies by 0x68 at +0x5b and scales by 8
then 9 at +0xfd. The second scales by 4 then 5 twice. The third
shifts by 5 and has only one deallocator call. Its second tree
traversal remains present. The model uses a zero-sized second row.

## Implementation and comparison

The Rust probe instantiates the Wave 3 SmallMap with three different
pairs of maps. It keeps B-tree iterator methods reachable so the compiler
emits out-of-line tree traversal. A preliminary Hashes probe with unit
second key and without those iterator users yielded 551 B. The current
model uses an uninhabited key in that position. The wrappers and field
types in src/lib.rs are layout hypotheses. Names do not establish the
payload semantics or the on-wire key encoding.

Two clean builds produce three distinct visitor symbols and one shared
unrelocated byte pattern. Each has its own seed, builder and cleanup
symbols. The replay checks those assignments against nine additional
full helper bodies (three seeds, three pair drops and three vector drops)
which earn no registry credit. All nine swaps with other 615-byte
visitors, including 0x375cb50, pass the mask but fail binding checks.
Exchanging the two 362-byte pair drops fails even outside the mask.
Growth operand and opcode mutations are rejected.

Three relocation-qualified visitors, zero raw-equal windows. Of 1,845 B,
1,659 are raw-equal and all 1,641 outside 51 four-byte PC32, PLT32 and
GOTPCREL fields agree. bodies.bin stores the original visitor bytes.
census.json records per-field offsets, addends, resolved operands,
symbols, hashes, caller sites and raw differences. offline.log records
the full lengths, raw counts and unmasked counts. Visitor exception
tables and CFI compare via the time packet, excluding the CIE personality
pointer and FDE CIE, initial location and LSDA references. The common
CIE is 0x103d604 and personality slot 0x64efa28.

## Reproduce

Linux x86-64, rustc 1.95.0, opt-level 3, overflow checks, ThinLTO,
16 CGUs, Python 3.12, capstone, pyelftools and GNU c++filt. From the
repository root with fresh build directories, static analysis only.

```sh
p=research/work-items/RE-001-node115-foundation-json-votes
bash "$p/build.sh" work/vote-trios-1
bash "$p/build.sh" work/vote-trios-2
python3 -B "$p/replay.py" work/vote-trios-1 work/vote-trios-2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration add --write to replay and run

```sh
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

Key and field decoders, builders, Vec::drop bodies, tree traversal,
vtables, final placement and whole-ELF identity remain open. No gate
change. Next isolate the first tag test in 0x3752080 and compare the
enum reader 0x430a870 reached from both uninhabited-key paths.
