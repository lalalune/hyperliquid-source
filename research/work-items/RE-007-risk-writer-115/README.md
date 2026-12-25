# RE-007 #3916 · Account selection and position value after a fill

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [position transition caller](../RE-006-node115-position-transition-caller/)
and [perpetual fill work](../RE-010-i3929-perp-fills/) identify the surrounding
flow. This packet follows the indirect call at `0x2419fde` in `0x2419810`
through the relative relocation at `0x64e5b50`, then the direct call at
`0x4487c1e`. It checks two complete FDE ranges. Names and units are inferred.

| Start | Exclusive end | Instructions | Raw object bytes equal | RELA fields | Equal outside fields | Codegen units |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 0x4487910 | 0x4487da8 | 239 | 1,142 / 1,176 | 9 | 1,140 / 1,140 | 1 |
| 0x4203320 | 0x42038d3 | 323 | 1,349 / 1,459 | 29 | 1,343 / 1,343 | 16 |

## Reproduction

Run from the repository root on Linux x86-64 with the materialized #115
ELF, vendored dependencies and cached locked Cargo inputs. The saved run used
Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0 and LLVM 22.1.2.

```sh
p=research/work-items/RE-007-risk-writer-115
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/prove.py" >work/entry-writer.log
```

`build.py` inserts `entry.rs` into the MIT [netting model](../RE-007-risk-netting-115/)
and uses the [finite clamp](../RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs).
It builds the index map and sink from `src/node115-risk-leverage-update`
and the reporter from `src/node115-overflow-event` with locked, offline Cargo.
The default temporary directory is under `work/`. To reuse dependency builds,
set `ENTRY_CACHE` to a dedicated directory for the `lev` and `overflow` targets.
The verifier checks the saved outputs by default. Its explicit `--write`
mode regenerates the two binary slices and JSON. Capture stdout separately
for `offline.log`. Only the independent Rust fixtures run natively.

## Observations and interpretation

* The writer selects one of two 288-byte sides with the entire 32-bit
  selector. Only tag 1 passes. The arithmetic uses the low selector byte.
  In particular 256 selects the second side and applies a positive delta.
  The saved size comes from side +8, the key from +248. The selected
  account enters the set at state +0x128 before the value change.
* The operand at position +16 can differ from the saved size. The latter
  controls the arithmetic. The former stays unchanged and supplies both
  sizes at the resize call. The write goes to +48 in the position, or +56
  in the 72-byte key and position pair. A zero result clears that word.
  Opening or crossing signs requires the price times the absolute new
  size to be strictly below `i64::MAX`. Same-direction growth adds the
  supplied value with unsigned saturation. Reductions first divide the
  new size by the saved size in binary64, then multiply by the converted
  previous value and truncate after clamping.
* A failed quantity conversion still leaves a newly inserted position and
  the touched key. The value write has not happened at any of the three
  tested arithmetic panic sites. The target records size and value
  overflows at distinct source locations. Both use the same K0 slot in
  Rust, so the Rust fixture checks the final site when both occur.

`vectors.py` uses the repository's offline x86 interpreter for 19 FDEs,
including the account hash and lookup, touched leaf insertion, position
entry, built-in leverage lookup, deque insertion, resize and notification.
The built-in zero table is modeled after initialization. Allocation, failure
and overflow reporting have explicit boundaries. `fixtures.rs` checks the
resulting stream against Rust, including neighboring fields, count, touched
key, first panic site and retained state. There are 1,282 occupied and
300 vacant positions, with a wrapped deque and initially empty notification
map. Of the 1,582 cases, 1,033 finish normally, 20 skip, and 285 quantity,
170 product and 74 previous-value conversions or checks fail. The interpreter
also checks a failed 232-byte allocation. Six instruction substitutions
and three separately compiled Rust mutations change the expected results.

## Comparison limits

`prove.py` compiles the connected source twice per profile with optimization,
checked overflow and GVN hoisting at depth four. Additional map users provide
generic compilation context only. In the one-unit build the child has
1,250 bytes. In the sixteen-unit build the caller has 1,253. The negative
bodies and helper comparisons remain in `offline.log`. Five secondary
bodies qualify outside their fields. Other helper sizes differ, including
the resolver, resize and notification. The two primary comparisons do
not establish a simultaneous compilation or helper equivalence.

`body.bin` contains unmodified symbols. `records.json` retains ordered
relocations and the decoded target use of every field. Per-use resolution
checks the entire body and rejects all 2,635 single-byte bit changes, 38
destination shifts and 38 bad addends. The compiler shares an unwrap
message and a Debug table across two sites for which #115 has separate
messages at `0x7c95fa` and `0x7db94c` and separate tables at `0x6484120`
and `0x6493768`. Their method pointers lead to `0x41d5100` and `0x4592980`.
Seven Location records have corresponding source tokens with different
coordinates. These are unresolved data and diagnostic identity questions.
Only the raw symbols enter the code registry. The two 80-byte compiler
FDEs at `0xebcd44` and `0xe88f64` in `frames.bin` match after resolving
the CIE backlink to `0xca6ed8` and the code displacement. Twelve frame
mutations fail.

Account creation, a transition of the nonempty set at state +0x110,
larger tree shapes, populated notification sinks, global initialization,
allocator internals and full panic handling remain outside this fixture.
No whole-component coverage or identity gate changes here.
