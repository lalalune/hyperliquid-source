# RE-007 #3916 · ReferenceOracle byte-sequence readers at 0x1868330 and 0x2fefc20

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References ba7c4626f7 and b3cb0dcbab. Can the first-party visitor and its cleanup regions
be reproduced from a derived four-field Rust struct? Two distinct complete
FDEs, both relocation-qualified. Together 3,298 of 3,568 bytes agree raw.
The 73 four-byte RELA fields leave 3,276 unmasked bytes, all equal.
No gate change.

## First reader at 0x1868330

All addresses are ELF VAs, ends exclusive. The [risk inventory](../RE-007-node115-risk-function-inventory/)
records the type lead. A direct call at 0x1b268d9 in
[0x1b258c0,0x1b27f5d) passes a pointer to a stack cursor at +0x2f0
with zero count at +0x300. The callee [0x1868330,0x18689ee) has
FDE 0x1089354 and LSDA 0x1a6020. [offline.log](offline.log) contains
the call slice, full compared bytes and exception sites.

The null and end tests precede the first byte load. Calls at offsets
+0x39, +0x1ce and +0x2f4 use 0x17fbb40 with length 0, 1 and 2.
At +0x29 the descriptor 0x641f360 points to the 38-byte expectation
at 0x5cb9d6. Its text names ReferenceOracle with four elements.
The four count overflow edges use serde_core/src/de/value.rs:1096:17.

| Byte | Call offset | Destination | Expected vtable | Expected text |
|---|---:|---:|---:|---|
| 1 | +0x92 | 0x27285f0 | 0x6438658 | a map or a sequence of tuples |
| 2 | +0x153 | 0x27262f0 | 0x6438cd8 | a map or a sequence of tuples |
| 3 | +0x28a | 0x2752b60 | 0x6439b58 | struct ReferenceOracleConfigs |
| 4 | +0x405 | 0x2728970 | 0x64390b8 | a map or a sequence of tuples |

The final field has a distinct missing case. At +0x4eb..+0x505
the sentinel selects words 0, 8, 0, 0. Stores from +0x593 put those
words at output +120 through +144. Cleanup multiplies capacities by
72 (+0x225), 32 (+0x384) and 56 (+0x5c5). The initial error path
writes 0x8000000000000001 at output +0.

## Second reader at 0x2fefc20

In [0x323a950,0x323cf32) the direct call at 0x323b900 sets up the same
cursor. Its destination [0x2fefc20,0x2ff0352) has FDE 0x11c54f0 and
LSDA 0x296e44. The descriptor at 0x6464930 selects the same expectation
text from a different VA, 0x796273. Length errors call 0x2f7fe90 at
+0x39, +0x1ce and +0x357. The four overflow checks use Location 0x6473f88.

| Byte | Call offset | Destination | Expected vtable | Expected method |
|---|---:|---:|---:|---:|
| 1 | +0x92 | 0x3600070 | 0x6466260 | 0x36cce90 |
| 2 | +0x153 | 0x35fed60 | 0x6465920 | 0x36cce90 |
| 3 | +0x29a | 0x42087d0 | 0x6483398 | 0x42291c0 |
| 4 | +0x468 | 0x3604580 | 0x64665e0 | 0x36cce90 |

At +0x1f0 the first field's sentinel selects the tree drop at 0x39371d0.
The other path computes the two runs around the deque wrap from +0x207.
It scales the start by 72 and calls 0x4532720 for the two slices at
+0x30e and +0x319. The landing pad at +0x6c2 calls the same helper at
+0x6cb for the remaining run. In the first reader, a single call at
+0x20f hands the deque to 0x24fb480. The second reader writes the same
default tuple at output +120 through +144 from +0x5f3.

## Reconstruction and limits

[probe.rs](probe.rs) adapts the MIT [binary fallback](../RE-007-risk-oracle-bin/)
and [config model](../RE-007-risk-oracle-configs-json/). Using a direct
SeqAccessDeserializer wrapper gave 1,716 bytes in exploration. The
actual rmp-serde 1.3.0 from_slice entry keeps the derived visit_seq
specialization separate and reproduces the extra spill at +0xa1.
The first build retains two owning iterator methods. The second also
retains the iterator for the nested 20-byte key map. With four codegen
units and the default import policy this gives 1,759 bytes and 38 fields,
an extent mismatch preserved in offline.log. Raising the ThinLTO
instruction import limit to 300 gives the 1,842-byte reader. In the
exploratory saved IR the shorter build had only a declaration of the
outer tree destructor in the reader unit. The increased limit permits
optimizing across that call. These flags describe reproducing builds.
The original build settings and crate partition remain unknown.
The map visitor only models rejection. In this specialization every
unsigned first byte fails, so the later byte paths are static evidence.
Successful map and array loads, field names, padding, default policy
outside this path and exact key/value types remain hypotheses.

Two independent rustc invocations using the same locked dependencies
give identical bodies, relocations and decoded unwind records.
A second checkout changed mangled symbol hashes and anonymous constant
numbers. Across roots the verifier compares symbol paths and the one-to-one
pattern of symbol references, ignoring Rust hash suffixes, anonymous IDs
and LLVM suffixes. The two local builds still require exact symbol strings.
The original record keeps the complete names. No code, displacement,
destination address or relocation metadata changes under this comparison.

For the first reader, 1,598/1,726 bytes agree raw. All 1,586 bytes outside the 35 four-byte
PC32, PLT32 and GOTPCREL fields agree. For each field the verifier checks
the object addend -4 and a single destination per symbol, then applies
S - 4 - P using the target addresses in [compare.py](compare.py).
The placed body agrees at all 1,726 positions. These addresses are
observed bindings, not a prediction of the global link. The CIE, CFA,
personality, LSDA bytes, 16 sites, filters and types agree.

For the second reader, 1,700/1,842 bytes agree raw. All 1,690 bytes
outside the 38 actual fields agree. The same placement procedure gives
1,842/1,842 and the same unwind checks pass, including 19 sites.

Of 12 first-reader helper comparisons selected through object relocations,
ten agree outside their fields, including the four byte handlers and
all three unwind drops. The 938-byte dying_next at 0x2441210 differs
at 769 unmasked positions. The one at 0x24500a0 builds to 958 vs 938.
For the second reader, 10/12 also qualify. The two misses are 0x39371d0
(1,049 vs 1,065) and 0x4532720 (953 vs 308). Across both readers the
verifier checks ten calls from matching unwind drops to shared callees,
including all three slice references in 0x3021080.

[records.json](records.json) retains all four negatives. The alternate
controls resolve the two 938-byte helper bodies from the second build
against the first reader's addresses. Both agree outside relocations.
Retaining the outer iterator too gives a qualifying 1,065-byte tree drop
with a 1,726-byte parent. With 16 units and import limit 50, the slice
drop matches outside relocations with a 1,759-byte parent. Separate
builds do not establish a single linked match. No helper is registered
again. The two reader bodies occupy disjoint ranges of bodies.bin at
offsets 0 and 1,726. The verifier checks the object string, vtable shape,
target vtable methods and selected RELATIVE slots. The remapped object
Location path is 60 bytes excluding its terminator vs a 64-byte target
path length, so data identity remains open. Helper linkage, unwind
beyond the reader, full vtable contents and whole-component equivalence remain open.

## Reproduce

Linux x86-64, Python 3.12 with Capstone and pyelftools. From the root,
use [run.sh](run.sh) for exact flags and the existing locked
src/node115-risk-question-rmp graph. Only synthetic Rust tests execute.

```sh
p=research/work-items/RE-007-risk-reference-oracle-bin
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/reader.log
cmp work/reader.log "$p/offline.log"
python3 -B "$p/register.py"
make verify catalogue-check
```

Pass --write to run.sh to regenerate bodies.bin and records.json.
Five tests cover layout, empty input, all 256 first bytes with and
without a suffix, isolated later visitors, wider binary markers and
truncation. The placement check rejects one bit flip at every position
and both adjacent start shifts. Next test whether a single codegen partition
can reproduce the tree and slice drops together with the second reader.
