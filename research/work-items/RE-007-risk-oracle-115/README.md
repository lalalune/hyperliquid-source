# RE-007 · #3916 · Oracle input values, clamp state and alert routing

- Component `risk` on Linux x86-64 node #115. SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are ELF virtual addresses. Ends are exclusive and come from the FDEs.
- Observations cover the input producer, its width calculation and consumption in the mark pass. Rust names, opaque fields and owner boundaries are inferences. The width function and its unwind record match after placement. Two surrounding compiler comparisons remain open. No progress gate is requested.

## Reproduce

From the repository root with the authenticated artifact, vendored dependencies, rustc and Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32 on x86-64 Linux, run

```sh
p=research/work-items/RE-007-risk-oracle-115
mkdir -p work
bash "$p/run.sh" > work/oracle-115-recheck.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates the TSV vectors, raw object bodies and JSON. The script uses a temporary directory in `work/` and a dedicated Cargo cache (`ORACLE_CACHE` overrides its path). It builds the locked, offline `src/node115-risk-spot-keyed-refresh` project for its real jemallocator rlib. The captured node and visor never execute. Only the independently authored Rust tests run natively. `offline.log` retains the raw ELF and compiler bytes, call sites, helper comparisons and replay results.

## Evidence

The earlier `RE-007-risk-oracle-clamp` experiment could not fix the input shape in isolation. The producer resolves the ambiguity. The two first words after the key hold a full-width option discriminant and a signed payload. The fourth word is a binary64 width. Bytes in an absent payload are immaterial. The collector writes the four words at `0x23797fa` and `0x237986d` for the first and later rows. The consumer reads the key and three words at ring offsets 0, 8, 16 and 24 or separate tree key and value arrays. Discriminant 2 represents iterator exhaustion. The interpreter varies the payload on absent inputs.

- `0x274f9d0` selects 1.0 or 1.5 from `0x451c00` by mode equal to 2. The tree tag at state +0x378 selects collection. The iterator captured at `0x274fa48` includes the metadata owner, range, set at +0x4c8, state and factor pointer. `0x274fa89` calls map construction at `0x2cfc8c0`, which passes the six words to `0x23795c0` at `0x2cfc8f0`. The outer caller stores the resulting map at argument +0x18. `0x2d193f0` copies it to stack +0x240 and passes that address in R8 through slot `0x64e80a0` at `0x2d1a109`. A second consumer call through the same slot at `0x5181b98` is checked separately.
- `0x23795c0` forms checked `dex * 10000 + i`, skips set members and calls `0x447fac0` before reading the mark. The mark is the u64 at +32 of a 96-byte row indexed by key modulo 10000. The signed multiplier from +0xf0 defaults to zero. A mark over i64::MAX or signed multiplication overflow yields `None`. A missing multiplier on an in-range mark yields `Some(0)`. The width is multiplied by the captured factor. The first allocation requests 128 bytes. Growth uses 32-byte elements aligned to eight. Both overflow operations report `asset/pdi.rs` line 32, column 14. Missing mark rows report `oracle.rs` line 433, column 18.
- `0x447fac0` reads the selector and asset byte +28. The tree form and a nonzero byte select the +0x338 map with default 0.5. Otherwise +0x318 supplies the override. On a miss, asset +24 selects the table through slot `0x64e6dc0` to `0x3c43150`. An empty first tier or a first-tier byte at +24 below six yields 0.2. Higher bytes select their reciprocal. The fixture uses custom table 50 and a distinct second tier to distinguish first from last. It also interprets the resolver for all 50 built-in slots. Slot 0 is empty. Slots 1 through 49 expose a first tier keyed by zero with the slot number as the leverage byte. The fixture supplies this post-initialization state from [the tier reconstruction](../RE-007-risk-tier-115/) after checking the initializer relocation. Both the tree and deque runs use these built-ins. Direct collector probes with a small selector exercise a route excluded by the outer caller.
- `0x38ba5d0` removes a timer for an excluded or unchanged key. An absent, nonexcluded mark row leaves the timer untouched. A cap takes precedence over band math, including cap zero. On the band path, the lower factor is `1 − min(width, 0.9)`, the upper factor is `1 + width`. Both products use the target round helper, nonnegative floor, nonfinite-to-zero handling, u64 saturation and a minimum of one. The lower clamp precedes the upper clamp even for inverted bands.
- A changed key acquires or initializes the timer before enabled-state gating. The first timestamp is retained and the latest timestamp refreshed. The default threshold is 10 seconds. Reporting requires elapsed time strictly above threshold, enablement and no mode-2 exemption for the full keys 125 or 135. Suppression can leave the price update enabled. Metadata checks occur only on the reporting path. Price and timestamp writes follow message creation. The multi-row panic case retains preceding writes and an earlier log entry, with no final alert. A reporting row contributes urgency for an absent value or a signed value strictly above 10,000,000,000,000. The batch ORs contributions and calls alert code 8 at most once after releasing input storage.

## Implementation and comparison

`clamp.rs`, `producer.rs`, `state.rs` and `width.rs` implement the pass and producer. `margin.rs` isolates the width routine for compilation. MIT inputs are the earlier clamp packet, `src/node115-base/src/l1_map.rs`, the early vacant-binding variant in `RE-001-node115-l1map-oracle-entries` and the resolver contract in `RE-004-i3908-perp-and-spot-meta-wave2`. The earlier book-refresh Rust caller provides context only. The new producer derives its filter, product and width from the distinct collector and lookup FDEs.

`build.py` uses Rust 2024, opt-level 3, checked overflow, 256 CGUs, single-threaded ThinLTO and saved objects. The producer uses LLVM import limit 75 to retain both tree search calls in each loop. The build uses a no-op linker for the object probes. It places source lines and remaps paths to reproduce observable panic and alert locations. These are reconstruction choices. The verifier resolves the nested path relocation in each source Location and compares the actual bytes with the target. The two builds agree on primary text, fields and unwind records.

| Routine | Target extent | Target / Rust bytes | Target / Rust branches | Target / Rust references | Interpreted target instruction starts |
| --- | --- | ---: | ---: | ---: | ---: |
| Mark pass | `0x38ba5d0..0x38bb164` | 2964 / 2982 | 78 / 82 | 49 / 49 | 569 / 599 |
| Filtered collector | `0x23795c0..0x2379b6b` | 1451 / 1435 | 43 / 41 | 25 / 25 | 298 / 318 |
| Width | `0x447fac0..0x447fe8e` | 974 / 974 | 45 / 45 | 9 / 9 | 188 / 224 |

`check_oracle.py` checks full target FDEs, decoded branch destinations, dynamic relative relocations, source relocation roles, floating constants, decimal scale table, template and five distinct Location records. `records.json` retains branch pairs, raw object RELA fields, semantic destinations, unwind records, hashes and helper results. The files `clamp.bin`, `producer.bin` and `margin.bin` are unmodified compiler bodies. Unequal extents receive no normalization mask or aligned score. For the width and equal-sized helpers, the mask is the four bytes of each object PC32, PLT32 or GOTPCREL field with addend −4. The deque searches and producer tree searches match raw. The clamp lookup, remove, entry, optional formatter, drop glue and producer reserve agree outside relocation fields. These helpers already have separate provenance. The 938-byte dying iterator differs at 769 unmasked positions. Timer insertion emits 410 versus 416 bytes.

### Width and unwind record

The earlier inline `map_or(0, …)` formulation in `before/width.rs` produces 978 bytes and ten references. The verifier rebuilds it and requires it to equal the saved negative control `before/margin.bin`. The separate `View::max_leverage` accessor gives a common 0.2 fallback for an empty first tier and a byte below six. Its internal default of 1 is a modeling choice. The result of the comparison cannot distinguish defaults below six.

Both independent builds agree with all 45 target branches. The raw object agrees at 940 of 974 positions, including two zero displacement bytes. All 938 bytes outside the nine fields agree. Resolving the ordered literal references, helper calls and GOT slots produces `margin-placed.bin`, equal at all 974 positions. The comparison rejects a single bit flip at each byte position and a separate shift of each of the nine destinations. For `margin-fde.bin` it checks the compiler CIE, the FDE range, all CFA instructions and the code relocation. Placing the backlink to the CIE at `0xca6ed8` and the displacement to the function gives all 60 bytes of the FDE at `0xebc630`. Six additional mutations cover its header and body.

The two fresh builds must agree exactly. A replay from a different path can rename numeric ThinLTO suffixes in the saved helper symbols. The JSON check allows a bijection on those suffixes only, and rejects splitting a repeated label, renaming a helper or changing a field width.

## Results and limitations

`vectors.py` and `producer_vectors.py` use the existing bounded `tools/x86_115.py` interpreter with authenticated bytes as data. The interpreter halted on the signed 32-bit source form of `cvtsi2sd`. Two local overrides check the exact four-byte encodings at `0x38bad38` and `0x447fe53` and model only those conversions. The harness follows the real map, arithmetic, date subtraction and custom-table search branches listed in the log. It models allocation, growth, release, memory movement, formatting, alert and panic boundaries. Formatter checks inspect the template, all five function pointers, arguments and log writes. Native Rust string rendering and the fixture-only time subtraction are independent test substitutes. Panic checks stop at the first panic call. Unwinding, built-in table initialization, timer promotion and arbitrary large or deep trees remain outside this replay.

All 258 pass cases and 302 producer cases matched independent Rust, including ring and tree variants, exact double bits, signed boundaries, disabled rows, timestamp boundaries, metadata errors and partial updates. Two forced allocation failures checked the size and alignment arguments at the target error boundary. `controls.py` rejected 28 instruction overlays without changing the ELF. Two separately recompiled Rust mutations failed their intended target-derived cases. Interpreted PC counts describe these fixtures only.

The pass differs in iterator setup, control-flow placement and register allocation. The collector omits two target overflow-flag branch sequences and uses different stack slots. The pass and collector have different CFA programs, LSDA and call sites from their targets. They receive no match credit here. The width comparison establishes this function and frame at the specified addresses. It leaves complete identity of the transitive callees and the rest of the node open.
