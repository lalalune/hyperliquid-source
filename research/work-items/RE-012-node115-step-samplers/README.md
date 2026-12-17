# RE-012 — How does the runtime time and group block steps?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
105,896,032 bytes. Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Component `node-runtime` with an ABCI formatting boundary. Addresses are
virtual, ends exclusive.

## Evidence

Change types: non-ui

Proof of change: [aux/steps.rs](../../../src/node-runtime/src/aux/steps.rs)
implements the two optional sampler states and their independent clocks.
[aux.rs](../../../src/node-runtime/src/aux.rs) exports this API and retains
the earlier duration totals utility. [Rust tests](../../../src/node-runtime/tests/step_samplers.rs)
consume two tables derived from the pinned ELF. [records.json](records.json)
retains the call sites, instructions, digests, visited address counts,
slot bindings and counterfactuals. [windows.json](windows.json) and
[rebuilt.hex](rebuilt.hex) retain the compiled comparisons.

Test results and runtime logs: [validation.txt](validation.txt) includes
the offline test and replay output, build hashes, earlier link failure,
and repository-wide failures observed across concurrent changes. Only
independently built code was run. No chain actions or public network.

## Findings

The setter at `0x51d0856` uses byte +0x18 to configure two groups.
[Prior setter mapping](../RE-008-output-flags-path-115/) shows a zero
on a traced poller path. No CLI flag for enabling this is assumed.
The source Location at `0x64bca88` is `node/src/group_and_seq_sampler.rs:169:10`.
The two FDEs call the same timer, difference, observation and cadence
routines. Their keys and observer creation differ.

| State | Sample entry | Key | Lookup | New observer host |
| --- | --- | --- | --- | --- |
| +0x12a0 | 0x5b2a130 | L1 tag byte | 0x4dc50c0 | 0x4da7e20 |
| +0x12d8 | 0x5b298d0 | unsigned word | 0x4dca370 | 0x4da5d60 |

* The 18 direct numeric calls in `0x54a9c70` pass keys 0–12 and 15–19,
  a common pointer spill at +0x50 and a checkpoint at +0x3c0, initialized
  via `0x54a9c89`. Two alternate branches reach guards for 4 and 5.
  [Prior begin_block mapping](../RE-008-height-advance-115/) binds the
  enclosing function. Five direct L1 calls in `0x54864a0` and `0x5a06600`
  use tags 0–4. Tag 5 has a display and threshold case only. These are
  direct instruction counts, with no claim about dynamic calls or order
  on any one path.
* Both read clock ID 1, apply `0x5c84210` to the supplied checkpoint,
  use zero for a backwards interval and convert the normalized duration
  by adding nanoseconds divided by 1e9 to the converted whole seconds.
  The second timer reading **replaces** the checkpoint before lookup.
  Existing keys skip constructor clocks and keep their observer.
* The path template is `c0 01 2f c0 01 2f c0 00` at `0x440e47`.
  Numeric names are `seq_task/begin_block/{n}`, with primary 0.01
  multiplied by the configuration factor and secondary 0.01. For
  `seq_task/l1/{step}`, secondary values in tag order are 0.15 or
  0.08, 0.03, 0.32, 0.05, 0.01 and 0.01. Tag 0 uses 0.15 for
  discriminants 10, 19–26 and 32. The primary divides the secondary by
  ten before applying the factor. The tables are at `0x917580` and
  `0x4671d0`. Both hosts request a count of one and pass elapsed seconds.
* The strict 15-second gate is per group. The grouping walk reads the
  observer's date word at +0x240 and count at +0x200. The flat form has
  an eight-byte prefix, hence +0x248 and +0x208 from the record start.
  Each pair is (count, key). With three or more dates the first pointer
  collection runs. With at least two dates and a UTC time of day at or
  past second 360 the second collection runs independently. Both release
  the pointer buffer. The Rust return exposes these diagnostics for tests.
  It makes no publication claim.

## Replay bounds

[samplers.py](samplers.py) interprets the original instructions using the
project scalar evaluator, including the dword-source `cvtsi2sd` at both
sites, with synthetic monotonic and UTC clocks, ready configuration and
memory. It enters the difference, lookup, host, constructor and factor
paths. Hooks implement empty promotion/drop, insertion, formatting and
allocation contracts. It checks the observation arguments and makes the
cadence hook return false. A second run starts with the same key in a
synthetic one-entry leaf. The observer and gate bodies are covered
separately by [foundation](../RE-001-node115-foundation-observer/) and
[UTC cadence](../RE-012-node115-utc-cadence/). The tests use the Rust
observer and exercise a day change, backward time and exact gate edges.

[walk.py](walk.py) separately enters the admitted branches at
`0x5b29a18` and `0x5b2a278` and stops at `0x5b29e27` and `0x5b2a687`
before map cleanup. It interprets the leaf iterators and pointer
collectors with allocator hooks. The date lookup and vector entry hooks
use equality of dword keys and preallocated capacity. A one-leaf tree
and three flat head positions (0, 10, 21 at capacity 11) give the same
pairs in all 98 rows. The fixtures compare sorted date keys. A flat
sequence with a different insertion order, internal tree nodes, real map
promotion, growth, allocator failure and unwind paths remain outside
this comparison. See [prior flat gate analysis](../RE-001-node115-group-sampler-gates/).

[fixtures.py](fixtures.py) covers all 79 configuration selectors for
each L1 tag and a numeric key, plus two 9-by-9 signed timestamp grids.
Unobserved keys are synthetic controls. The 715 fresh and repeat rows
and 98 grouping rows visit 1,514 distinct PCs in 597,761 interpreted
steps. Fifteen independent instruction mutations change timing,
thresholds, collection decisions or the observed count. This is bounded
coverage. The Rust interface receives the step from its caller and has
no live ABCI execution driver binding here.

## Compiled bodies

[formatters.py](formatters.py) checks the two pointer slots and their
unique RIP-relative uses in .text for the specified MOV, LEA and FF15/25
encodings. It pairs complete STT_FUNC bodies with exact FDE extents.
Only four-byte PC32 and GOTPCREL RELAs with addend -4 are masked.
Binding each operand to the checked destination reproduces all target
bytes. Independent bit flips at every body byte fail comparison or
destination checking. Six adjacent-arm redirects fail the jump-table
check. The table, literals, template and 200-byte decimal lookup are
checked separately.

| Target | Build | Bytes | Raw equal | Equal outside RELAs | New credit |
| --- | --- | ---: | ---: | ---: | --- |
| 0x41c9f80 | standalone module | 148 | 96 | 96 / 96 | abci |
| 0x44e99a0 | runtime ThinLTO | 58 | 47 | 46 / 46 | node-runtime |
| 0x46dd620 | runtime ThinLTO | 249 | 241 | 241 / 241 | already registered core |

Attribution follows [the prior L1 name writer](../RE-008-abci-step-names-115/)
and the numeric formatter's sole observed use at `0x4da5de1` in the
node sampler host. These are functional attributions. The original
Rust definitions and crate boundaries are unknown. The standalone module
also reproduces the numeric formatter. Its unsigned helper is 9 bytes
versus 249. In the linked test the L1 formatter is 169 bytes versus 148.
Both misses are retained. No single build reproduces the entire chain.
No credit for the enclosing samplers, library callees, vtables, unrelated
data or the whole ELF. Full module identity remains open.

## Reproduction

From the repository root with the pinned input and offline dependencies
available, use fresh output directories.

```sh
p=research/work-items/RE-012-node115-step-samplers
d=work/runtime-gossip-115
python3 -B "$p/verify.py"
for n in 106 107; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
bash "$p/compile.sh" "$d"
python3 -B "$p/formatters.py" "$d/build106" "$d/build107"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The scripts compare fresh output to the retained files by default.
The Rust compiler, source paths, dependency state and flags affect the
hashes. Catalogue tests pin the two added rows and 206 first-party bytes.

