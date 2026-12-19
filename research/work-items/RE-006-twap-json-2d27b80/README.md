# RE-006 #3915 — pretty JSON TWAP state, order and trigger writers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base def114e978 plus RE-006-twap-duration-391ac90. Static only. MIT.
Two new FDE comparisons and ten replacements. No gate change.

## Evidence

The four state VA intervals have complete .eh_frame extents, no LSDA.
The two middle-region states and eight order and trigger bodies were in RE-001-node115-residual-twap-json.
The same two independently authored Rust state specializations explain
these four direct sequence calls.

| Sequence call | State interval | Spec | Raw | RELA |
| --- | --- | --- | --- | --- |
| 0x256dd7d | 0x2d27b80..0x2d27ec8 | 0x2d2b7f0 | 731/840 | 28 |
| 0x254b83d | 0x2d27ed0..0x2d28218 | 0x2d2ba60 | 731/840 | 28 |
| 0x460625d | 0x38c6a20..0x38c6d55 | 0x38ca540 | 729/821 | 27 |
| 0x46050fd | 0x38c6fc0..0x38c7308 | 0x38ca280 | 744/840 | 28 |

The 840-byte writers pass the E key explicitly. The 821-byte writer
delegates that key to 0x39182f0. The first two have 56 different code
bytes but exactly one different resolved referent, the spec displacement
at +306. Confirm its destinations independently in the order writers
at 0x2d2a970 and 0x2d2b240. The calls at +212 in the specs lead to
0x25b0f10 and 0x2590000 respectively. At +79 those asset writers call
0x2e06970 and 0x243c060. Both decimal writers load the digit pairs
00 through 99 at +34, respectively from 0x616eed and 0x5ee1da. Replay
verifies all 200 bytes in each table. The market names are probe
parameters. These observations do not identify either market.

Each order independently reaches the same specification used by its
corresponding state. The additional eight full FDEs have no LSDA.
The order extent is 656 bytes and the trigger extent is 595 bytes.

| Sequence call | Order | Trigger | Spec |
| --- | --- | --- | --- |
| 0x2557d0d | 0x2d2a970 | 0x2d29f70 | 0x2d2b7f0 |
| 0x252133d | 0x2d2b240 | 0x2d29d10 | 0x2d2ba60 |
| 0x462d14d | 0x38c9dd0 | 0x38c8840 | 0x38ca540 |
| 0x4612c4d | 0x38c8d00 | 0x38c8aa0 | 0x38ca280 |

Within each region the trigger object texts match each other. Every
resolved destination also agrees. The order texts match before linking
but the trigger and spec operands at +299 and +397 resolve differently.
Rebinding either to its twin breaks the comparison. The trigger writes
optional a and required p. The order writes u, t, s and T. Test both
the key bytes and the case of each letter. At 0x64df508 require a
GLOB_DAT relocation naming memcpy with zero addend. Its runtime
implementation is outside this static comparison.

## Reproduce

Use fresh work/i75pretty and work/i75orders directories from the repository root on Linux
x86-64 with Python 3.12, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0 (59807616e). build.sh reuses the MIT Rust harness, Cargo.lock,
state, order and trigger probes from RE-006-node115-orderbook-twap-writers
and RE-001-node115-residual-twap-json. Two locked, offline release builds
per specialization, 4 jobs, ThinLTO, overflow checks, 16 CGUs. Neither
executable is run.

```sh
p=research/work-items/RE-006-twap-json-2d27b80
bash "$p/build.sh" >work/pretty-build.log 2>&1
python3 -B "$p/pretty.py" >work/pretty-check.log
cmp "$p/offline.log" work/pretty-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --generate for windows.json, raw.bin and bodies.bin and --register
for the existing registrar and byte_windows_io. Run make catalogue then
make verify catalogue-check. Each linked and raw blob uses the offsets
in windows.json. Count each target extent once.

## Comparison and limits

The sibling measure function checks whole STT_FUNC sections, key data,
helpers, caller edges, CFI and operand offsets. Require both builds to
agree and reproduce the two earlier unplaced sections. Use their
target-assisted placements and translate the lower bindings with the
sibling EARLY dictionary plus EXTRA in pretty.py. All slot displacements
use S - 4 - P. 7,421/8,345 bytes agree before placement, all 8,345 after
251 fields, without a code mask. offline.log retains the differing
offsets, each field and helper sizes. Single-byte damage at every offset,
short and long extents fail. CFI comparisons allow CIE distance, initial
PC and trailing zero padding. The lower two reuse the validated 840-byte
frame with its own CIE and PC distances recomputed for each VA.

GOT entries, serde_json Locations and the unreachable string are checked.
Source and target path prefixes differ. No vtable or whole-data claim.
The execution and notional adapters may share a compiler section and
reach distinct native targets. Timestamp and numeric
adapters remain open. The state and order builds here still compile an
872-byte spec. RE-006-twap-spec-2d2b7f0 tests separate builds for those
613- and 696-byte destinations. Trigger and order roots also require
different inlining decisions as in the earlier packet. There is no
single linked build claim. No helper or table receives extra credit.
