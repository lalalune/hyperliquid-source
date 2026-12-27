# RE-010 #3924 · Central HIP-3 deployment

Component `action-dispatch`. Sole target Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All addresses below are ELF virtual addresses with exclusive ends.
New code is MIT.

The [scope census](../RE-010-node115-action-dispatch-scope/scope.tsv)
lists `0x29467e0` as the central deploy entry. The [earlier adapter
study](../RE-010-node115-set-sub-deployers-adapter/README.md) traced its
raw arm 11. Can Rust reproduce the full class check, all 18 clone arms,
the seven nested proxy cases, the handoff and the unwind paths?

## Observed comparison

[deploy.rs](deploy.rs) yields a single 6,160-byte `deploy` symbol.
Two independent ThinLTO builds agree on the extracted code, relocations,
tables, helpers and unwind records. [records.json](records.json) retains
both target and rebuilt bytes, difference offsets, compiler commands and
field records. [bodies.bin](bodies.bin) is the unplaced Rust symbol.

| Check | Result |
|---|---|
| Target FDE `0x115afe4` and compiler STT_FUNC | `0x29467e0..0x2947ff0`, 6,160 bytes, 1,234 decoded instructions |
| Call sites inside the two checked caller FDEs | `0x2bdca84` and `0x2c1c9e1` |
| File bytes before placement | 5,746/6,160 equal, 0/1 functions raw equal |
| Outside the 104 four-byte compiler fields | 5,744/5,744 equal, 1/1 functions relocation-qualified |
| After placement at observed addresses | 6,160/6,160 equal, SHA-256 `387ad094bfeb01913eb0641c0fb5adc019abf5794d1480114c163b9e8020d077` |
| CIE `0x103d604` and FDE program | 32 and 68 bytes respectively, equal with resolved personality and LSDA |
| LSDA `0x2436c0` | 181 bytes, 28 call sites and filters equal |
| Outer table `0x5fe548..0x5fe590` | 18 cells, 72/72 placed bytes equal |
| Proxy table `0x5fe590..0x5fe5ac` | 7 cells, 28/28 placed bytes equal |

[verify.py](verify.py) checks that each of the 2 PC32, 35 PLT32 and
67 GOTPCREL fields is a four-byte operand at a decoded instruction
boundary. No other code bytes are masked. The verifier binds each
symbol to a #115 destination by use and monomorphization. It applies
`S + A - P` at the measured VA. All addends are −4 except +68 for the
second table base in the combined `.rodata.deploy` section. It resolves
the five relative slots, the `memcpy` import and the `_Unwind_Resume` PLT
entry through ELF relocation records. One external Rust function
`raw_error` shares `0x64df498` with the twelve other allocation failures.
Its nonzero `Layout` passes alignment 8 and size `16 * tier_count` to the
same observed handler. The addresses are constraints from #115. This
comparison does not recover the original link graph.

The [unwind reader](../../../tools/unwind_compare_115.py) resolves
`rust_eh_personality` and the LSDA pointer, compares the CIE and CFA
including padding, then checks the exception table and action filters.
[tables.bin](tables.bin) is built from all 25 compiler PC32 addends.
Every cell lands on a decoded instruction inside `deploy`. The
[code shard](../../byte-windows/action-dispatch-ad23-hipdeploy.json)
covers the central function alone. [data-shard.json](data-shard.json)
covers the two placed tables separately. Neither shard claims helper
code, registry-wide coverage or milestone completion.

## Behavior and reconstruction

The entry receives a result pointer in RDI, a borrowed action in RSI,
a user pointer in RDX and state in RCX. A copy of the 20 user bytes goes
to `0x2a8a770`. The adapter reads the returned account byte at +0x3c.
Class 4 needs the flag at state +0x7b8. All other tested classes pass
when below 3 or when the flag at +0x7b9 is set. Failure writes tag 15
and error `0x185` at result +0x10. Successful paths own a new action and
call `0x2c47660` at `0x294767d` with the original result pointer, state,
original user pointer and stack address of the copy.

The action names below are local interpretations of the Rust layout.
The [#3912 action probe](../RE-010-i3912-action-traits-clone-debug/harness/action_traits_crate/src/deploy.rs)
supplied MIT Rust variant and field models. Gate and reply carriers
adapt the [class wrapper study](../RE-010-node115-class-gated-wrappers/README.md).
The [row clone study](../RE-010-node115-hip3-vec-clone/README.md)
supplied the 56-byte order grouping. This experiment checks these models
against the current target and their active fields at the call boundary.

| Internal tag | Copy path |
|---|---|
| 0, 1 | Registration forms with distinct modes, optional schema and gas |
| 2 | Oracle prices, external prices and a vector of maps |
| 3, 5, 14 | Trading flag, fee recipient or disabled exchange |
| 4 | Exchange and table names, then a 16-byte tier per row |
| 6–10, 12, 13 | Five ring or tree specializations for market settings |
| 11 | Exchange name and 22-byte sub-deployer records |
| 15, 16 | Annotation with optional name and keywords, or migration schema |
| 17 | Exchange name plus proxy action or oracle update |

Within tag 17 the first payload word equal to `0x8000000000000007`
selects the oracle path. A nonnegative word selects the proxy order
case (5). Other valid negative encodings use the low bits as proxy
indices. The three boolean variants share `0x2947605`. The other
cases clone cancellation records, optional assets, order and optional
builder rows, or an amount string and a destination.

## Behavioral comparison

[fixtures.rs](fixtures.rs) builds a standalone, synthetic Rust driver.
It verifies typed equality of the owned action, absence of buffer
aliasing, caller identity and the reply. The driver emits only active
fields, their offsets and the 20 result codes for each action. In
[vectors.tsv](vectors.tsv), columns give the outer tag, subcase, size
case, result string and field projection. `D` and `E` denote the two
synthetic downstream replies and `C` the class rejection. Field names
encode scalar bytes (`b`), strings (`s`), empty maps (`m`), fixed rows
(`v`), strings in a vector (`w`) and maps in a vector (`o`). Each row
descriptor gives stride, alignment, initialized width and payload.

[vectors.py](vectors.py) uses the [Python instruction model](../../../tools/x86_115.py)
on the authenticated ELF. It follows the adapter and 21 helper entries,
including the actual one-account lookup path, empty map clones and
vector clones. The synthetic account table holds a single matching
record, with the fallback initialization word assumed complete.
Allocation, `memcpy` and downstream dispatch use local hooks. The
driver compares all projected fields, length and capacity, fresh
storage and allocation sizes, source preservation, actual table
indices, output identity and reply values. No captured program runs.

The 100 projections include lengths 0, 1, 3 and 101, empty maps of
both kinds, optional fields and all nested proxy cases. The Cartesian
product with five classes and both flag bits gives 2,000/2,000 matching
cases. Of those, 1,600 forwarded and 400 rejected. The model observed
1,936 allocations and visited 1,069/1,234 central instructions. Failing
each allocation once on one allowed path per projection exercised 121
error paths. The model checked the layout arguments and stopped at the
allocation-error boundary, bringing coverage to 1,109/1,234 instructions.
The Rust driver separately checks a nonempty tree and a wrapped ring.

## Reproduce

Run at the repository root in a full checkout on Linux x86-64 with
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2).
The allocator comes from the existing [locked harness](../../../src/node115-risk-spot-keyed-refresh/Cargo.lock)
and its vendored dependencies. Build commands use only local files.

```sh
p=research/work-items/RE-010-i3924-ad23-hipdeploy
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --static
python3 -B "$p/registration.py"
python3 -B -m unittest tests.test_action_dispatch_class_gate_115 tests.test_action_dispatch_class_gated_wrappers_115 tests.test_action_dispatch_hip3_admission_115 tests.test_unwind_comparison_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses `cargo +1.95.0 build --quiet --locked --offline --release -j1 -p tikv-jemallocator`.
It compiles the independent binary crate to objects using edition 2021,
`-O -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csymbol-mangling-version=v0`.
The fixture binary uses `--cfg fixtures` and local boundary definitions.
The build arguments are in `records.json`. `$DEPS` denotes
`work/hipdeploy/target/release/deps`. `$TMP` is a fresh directory under
`work/hipdeploy`. Static replay rechecks the saved comparison and runs
the Python model with the saved Rust projections. `--write` refreshes
the packet from a build. `--emit-shard` emits the code shard.

[registration.py](registration.py) checks the two shards together
using `load_coverage` in a temporary directory. It copies the authenticated
ELF into scratch for this check. The Linux log used a separate copy of
the code shard at `work/hipdeploy/code.json`. To also exercise the newer
comparator, use the following from the base checkout.

```sh
mkdir -p work/hipdeploy/upstream
git show 9a2a6afe921c4a56ff61f620fda1fd5f4cac156f:tools/byte_progress.py > work/hipdeploy/upstream/byte_progress.py
PYTHONPATH=work/hipdeploy/upstream python3 -B "$p/registration.py"
```

## Evidence

Change types: non-ui

Test results: Duplicate builds, static replay, 2,000 differential cases,
121 allocation failures, isolated code and table registration and 22
related unit tests passed. The vendored allocator emits two unexpected
configuration warnings. The unrelated admission-arm test reports a
known IndexMap panic location difference. The verifier rejects 545
changes to relocation metadata and 6,551 byte or extent mutations of
the placed body, tables, CFA, CIE and LSDA. The interpreter also
detects changed class thresholds and incorrect strides in both loops.

Proof of change: An ordinary slice-checked `Vec::clone` for the tiers
reaches the exact length, jump tables and frame but misses 13 bytes
outside compiler fields from offsets `0x4b9` through `0x4df`. The
negative build is retained under `record.negative`. The matching
implementation uses the nonempty slice's allocation layout, checked
spare-capacity writes and the initialized count. This produces the
observed count-down comparison in the second loop test.

Runtime logs: [Fresh offline Linux checks](offline.log),
[raw comparisons](records.json) and [synthetic results](vectors.tsv).

## Limits

The precise source names and compiler flags remain inferred. The
21 direct non-PLT callee comparisons in this build give 11 matches
outside compiler fields with equal unwind records. These are five
tree clones, three ring clones and three drop helpers. The remaining
two ring clones and six vector clones differ in extent. Account lookup
and dispatch are explicit Rust call boundaries. The dispatch
implementation, nonempty map traversal in the instruction model,
native unwinding, the sibling standalone clone at `0x5201f30` and
whole-node equivalence remain open here. The next question is how the
downstream `0x2c47660` consumes the owned action and chooses its reply.

## Integrated replay

Linux rebuild on
`3ec973d625a1aced38545d4d46000651ed099323`.
The current registry reader is included in the checked source list. The
two builds on different checkouts selected different Cargo filenames for
the same locked allocator. In the command log, `$ALLOC` denotes the unique
`libtikv_jemallocator-*.rlib` in `$DEPS`. The compiler receives its actual
filename. All bodies, relocation checks, tables and vectors are unchanged.
