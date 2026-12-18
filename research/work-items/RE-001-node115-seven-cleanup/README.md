# RE-001 #3929 · Cleanup and B-tree iteration beyond component readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 85df34d5e8. ELF VAs. Static analysis and offline builds only.

## Question and observations

Which unassigned callees on the [seven-area paths](../RE-001-node115-evm-broadcaster/inventory.tsv)
are compiler glue or library iterators? A search of two p05 builds against
open outside ranges identified the following complete FDEs. [verify.py](verify.py)
replays the selected comparisons and incoming transfers. The selection
is bounded. No claim of exhaustive generic coverage.

| Path witness | Starts | Count |
| --- | --- | ---: |
| staking | 0x1da55e0 0x302bb60 0x302d670 0x302f100 0x3f3e810 0x3f41c10 | 6 |
| bridge | 0x34a8530 0x34a8de0 0x34abab0 0x34ac730 0x3653a80 0x3d60780 0x3d64a10 | 7 |
| l1-shared | 0x34ae5d0 0x452ded0 0x45305c0 | 3 |
| dex-registry | 0x5b0f1b0 | 1 |
| info-api | 0x5b121d0 | 1 |

The 18 bodies have 134 incoming calls and nine jumps. Three conditional
jumps have six-byte encodings. [census.json](census.json) gives the
exclusive ends, raw hashes, caller PCs and bytes, field offsets, symbols,
relative unwind programs, normalized comparisons, differences and
predecessor paths. The scan traverses all 135313 text FDEs. Path witnesses
follow function and data edges from the preceding inventory. They supply
a research allocation only. For example, 0x45305c0 has 51 sites across
17 referring functions and is reachable from bridge, staking and l1-shared.
Both 417-byte bodies are reachable from info-api and evm-rpc.

The bridge paths from 0x3cd0480 and 0x3ccc690 reach the two sorted
iterator drops through 0x35600d0 and 0x356b7a0. At operand +17,
0x34abab0 reaches 0x3d64a10 and 0x34ac730 reaches 0x3d60780.
Their other internal destinations are 0x34a8530 at +243 and
0x34a8de0 at +230. All four source symbols agree with a matching
child candidate. 0x3653a80 implements Iterator::next in the compiled
DedupSortedIter probe. 0x1da55e0 has four incoming calls from the
[EpochValues reader](../RE-001-node115-staking-map-closure/) at 0x1f4a3a0.

## Four bridge rows for ownership review

From 0x3d64a10 field +349 and 0x3d60780 field +317, the source
symbols lead to drop_in_place of two tuple layouts. Their target
destinations 0x3d56900 and 0x3d57190 each have just that referrer.
The same probe bodies fit 0x34a6ad0 and 0x34a76d0 respectively.
All four comparisons give 185/204 raw and 184/184 outside five fields.
Within each pair all five destinations agree. The two pairs have
different targets at fields one and three. See bridge_context in
the census. These are alternative comparisons for the already registered
[upper twins](../RE-001-node115-upper-twins-9/) and their siblings.
The different mask count in the upper-twin registration reflects its
different input body.

The compiled caller plus the four direct matches support reviewing all
four as rust-core glue. Treating this group consistently with the new
drops would move the [frozen bridge proposal](../RE-001-node115-staking-map-closure/members.tsv)
from 348 to 344 (144 raw, 188 relocation only, 12 open). This is a
sensitivity calculation. The underlying bridge-specific types and the
boundary between specialized glue and first-party state remain under
review. The four registrations and the frozen member list are unchanged.

## Comparison and interpretation

15 core drop_in_place and three alloc bodies. Each of two saved-object
builds gives the same body, offset, kind and addend sequence, with equal
interpreted unwind programs for the selected symbols. There are 15
distinct [source byte strings](bodies.bin), 6282/6880 target bytes raw
equal and 6240/6240 equal outside 91 PLT32 and 69 GOTPCREL fields of
four bytes each. The details.fields columns are offset, type, source
referent, target address, resolved address and preceding two bytes.
First and last unmasked flips and shifted starts fail. A changed field
can pass normalization. For each pair below only one resolved destination
differs. The replay redirects it to the sibling and requires the
destination check to distinguish that change.

| Source body shared by | Operand | First destination | Second destination |
| --- | ---: | --- | --- |
| 0x302bb60 and 0x3f3e810 | +428 | 0x300c7e0 | 0x3f273a0 |
| 0x302f100 and 0x3f41c10 | +689 | 0x30087b0 | 0x3f22fa0 |
| 0x5b0f1b0 and 0x5b121d0 | +399 | 0x5b28c30 | 0x5b0bcd0 |

Aliases are retained. The last pair matches both SpotMarket and PerpMarket
probe layouts. OutcomeDeployerState and DeployerState both fit 0x34ae5d0.
Original generic arguments remain uncertain. Each target start contributes
one dependency comparison. No first-party member or gate added.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, binutils 2.42, rustc 1.95.0 and the offline lock. Reuse
the [epoch builds](../RE-001-node115-staking-map-closure/README.md) or
start with fresh directories. The existing p05 harness uses release
optimization, overflow checks and ThinLTO. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-seven-cleanup
h=research/work-items/RE-001-node115-vendored-p05-json-access
CARGO_BUILD_JOBS=2 bash "$h/build.sh" work/p05a13
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --manifest-path "$h/harness/Cargo.toml" --target-dir work/p05b13
python3 -B "$p/verify.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write to regenerate the census and --cache only for a subsequent
scan of the same target. Registration uses --register on the last Python
command and make catalogue. Raw unwind encodings, exception tables, full
helper identity, non-FDE code, indirect transfers and final linking remain
open. Next resolve the three differing cleanup destinations against their
specific enclosing type layouts.
