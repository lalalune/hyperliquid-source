# RE-009 #3910 · Two checkpoint height selectors in one Rust link

**Both selectors survive in a single ordinary Cargo link.** They have distinct
3,467-byte FDEs, distinct home displays and the different error cleanup chains
seen in Linux x86-64 node #115. The same image also contains the vector scanner,
its 518-byte parent and a single shared argument cache with the 2,364-byte
initializer. The two selectors still reach separate copies of the same marker
helper where the node shares one. The scanner shares some helpers with the
upper selector where the node has a third copy.

- Node `artifacts/node/115/hl-node` SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source reference `e5492762d03394abe0da53b41bcb0d5a1c51d4f6`.
- Fresh Rust PIE SHA-256
  `6a436f12c59f255b7917dc42b686ec8dd65326ee2953dc39dcf33237577dbc32`.
- Static analysis and offline compilation only. Neither the node nor a test
  executable ran. All addresses below are ELF virtual addresses.

## What was tested

[scan-group35](../RE-009-i3910-scan-group35/) used one physical selector
for two node contexts. [save-reference](../RE-009-i3910-save-reference/)
and [save-followup](../RE-009-i3910-save-followup/) supplied the higher
individual field counts in different links. The new result retains both
individual profiles together. It covers a smaller graph than the earlier
checkpoint group. The group as a whole has not been relinked here.

| Node | Linked | Bytes | Equal raw object | Equal raw PIE | Equal outside RELAs | Accepted fields | Writable | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x25d3f20` | `0x5ca40` | 3,467 | 3,069 | 3,072 | 3,059 | 87/102 | 15 | 32 |
| `0x59ffa30` | `0x46200` | 3,467 | 3,137 | 3,145 | 3,059 | 87/102 | 15 | 32 |
| `0x4468e30` | `0x45460` | 2,960 | 2,632 | 2,637 | 2,624 | 75/84 | 9 | 25 |

[records.json](records.json) contains these three complete callers.
The unchanged [reference classifier](../RE-009-i3910-storage-reference-check/refs.py)
accepts 249/288 fields across 9,894 bytes, including 126 code, 37 data,
67 symbol and 19 source-location references. All 8,742 bytes outside
the 288 four-byte object relocations agree. The remaining 39 fields are
writable. Each of the three callers matches its full prior field profile.
The gain is simultaneous coexistence and a more complete call graph.
No additional registry bytes, component ownership or acceptance gate is claimed.

The verifier reads the actual node operands for the reference audit. It
also decodes the independently prepared
[home placement](../RE-009-i3910-home-placement/placed.bin) against each
field. It discards the classifier's operand overlay. No patched caller
bytes or measured displacements are linked into the comparison.

## Call edges and alternatives

- The node calls its lower selector at `0x2add106` and `0x2cc15de` and the
  upper one at `0x5646a27`. The fixture's two direct calls at `0x59733` and
  `0x59723` select the two different FDEs. These are comparison callers.
  The three surrounding node functions are outside this build.
- All 23 selector fields that differ in destination select separate targets
  in the new image. They comprise 14 distinct pairs of code roles and two
  pairs of source locations, with repeated uses. Both home displays have
  61 bytes. The lower `+0x39` reaches `0x64ae0` for `0x25eb3b0`. The upper
  reaches `0x55510` for `0x5a2edc0`. The diagnostic call at `db/src/db_home.rs:21:24`
  retains distinct Location records.
- Each of `+0x14b`, `+0x73b` and `+0x8e4` calls the same 110-byte
  `anyhow::Error::msg` within each selector. The next two calls at operand
  offsets 66 and 149 reach a 167-byte constructor and then a 159-byte or
  90-byte cleanup. The respective node chains are
  `0x2a02000 → 0x2a020b0 → 0x29e1900` and
  `0x4ece230 → 0x4ece2a0 → 0x4e4e1f0`. Swapping the selectors retains
  both masked caller bodies but loses those three fields in each direction.
- The verifier checks the four direct 938-byte iterator references and
  both nested calls from the 196-byte BTreeMap drop in each context.
  The two physical iterators and drops stay separate between selectors.
- Of 79 shared node operands, 78 also share a destination in the candidate.
  At `+0x4f7` two 403-byte marker bodies at `0x5df30` and `0x476f0`
  correspond to `0x1696b90`. The [controlled builds](alternatives.log)
  show why this remains open. Sharing one public definition changes the
  direct `e8` to a six-byte `ff 15` and yields 485 differing bytes per
  selector and 494 in the scanner against the original fixed masks.
  Safe identical-code folding retains two markers.
- The scanner uses `0x55510` for the node's third display `0x44dbed0`
  and shares its error and BTreeMap chain with the upper selector.
  The separate scanner in the binary target loses the three error
  references. The library target's parent `0x45ff0` matches the
  518-byte `0x4468c20` outside 18 RELAs, with 12 accepted and six
  writable fields. Its direct call at `+0x31` reaches the chosen scanner.
  Both 518-byte parents match in isolation. Their linked scanner targets
  disambiguate them.

[witnesses.json](witnesses.json) preserves both alternatives per target
alongside the selected records, the driver, helper bytes, masks, redirects
and unwind comparisons. There are 45 physical helper functions against
60 distinct node helpers and 61 comparisons. The direct and nested helper
bodies agree outside their own compiler fields. All three callers match
the CIE, CFA, personality, LSDA and type records under the existing
[frame comparison](../RE-009-i3910-load-reference/check.py). The 518-byte
parent also matches all four LSDA sites. Among helpers, `0x141e3a0`,
`0x391def0` and `0x5223620` have four additional trailing `DW_CFA_nop`
bytes in the compiled image. These remain strict differences.

## Shared arguments and compiler choices

All 39 writable references plus six in the parent reach the same
32-byte argument object at `0x11f230` for node `0x64f01c0`. Its
RELATIVE initializer points to `0x4d2a0` for `0x1568de0`.
The verifier checks the existing
[arguments placement](../RE-009-i3910-arguments-proof/), object and actual
linked initializer. The PIE matches 2,164/2,364 raw bytes and 2,148/2,148
outside the 54 fields. The classifier accepts all 54. The initializer has
12 LSDA sites and four extra trailing CFA padding bytes. Initial state
and constructor identity do not establish runtime values or order of use.

[stage.py](stage.py) uses the existing locked `checkpoint-scan` library and
binary targets. They compile the same Rust file as a library module and a
binary, share the path functions and argument cache, and call the original
`exact::<true>` selector. The selector, scan, validation, lookup and error
branches are unchanged. Each fixture keeps its variable shard input.
The driver compares both selectors for the same height. It also retains
the public argument-summary function and the real `2>&1` predicate by
address. The predicate is a separate compiler input and never runs inside
the initializer. The [arguments-link](../RE-009-i3910-arguments-link/)
item order keeps the two diagnostic coordinates. The lockfile is compared
byte for byte. No additional Cargo package, native object injection,
linker placement script or explicit address is used.

The release build uses Rust 1.95.0, LLVM 22.1.2, ThinLTO, overflow checks,
12 library units and eight binary units. The LLVM import limit of 190,
import evolution factor of 0.45 and specialization flags in
[build.sh](build.sh) are fitted compilation choices. The original package
partition, optimization flags and addresses remain unknown. Using the
default import evolution factor in this context changes both 205-byte
vector Debug functions to 119 and 115 bytes. The [plain build](plain.log)
retains the caller profiles with the original 2,399-byte initializer.
The [joint build](joint.log) and [plain build log](plain-build.log)
retain Cargo's warnings, including the library's unrecognized `driver`
configuration name. Only the binary receives `--cfg driver`.

## Reproduction

From the checkout root with the pinned node, Python 3.12, Capstone 5 and
the repository's ELF readers, replay [proof.log](proof.log) and 15 rejection
controls. The replay uses the frozen integration baseline and prior
placements. It pins `verify.check` separately from changes to the current
aggregate tables.

```sh
p=research/work-items/RE-009-i3910-jointheight44
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

To regenerate comparisons on Linux x86-64, use Rust 1.95.0 with the
[locked dependencies](../RE-009-i3910-save-reference/Scan.lock) cached
locally, native build tools and fresh output directory names. These commands
compile the locked allocator from source and use one Cargo job.

```sh
bash "$p/build.sh" b
python3 -B "$p/verify.py" --link work/jointheight44-b/link
python3 -B "$p/alternatives.py" work/jointheight44-b
bash "$p/build.sh" a plain
python3 -B "$p/verify.py" --link work/jointheight44-a/link --plain
```

The fresh verifier extracts the linked post-LTO objects using the linker
map, repeats the unchanged classifier on both choices, checks the
[original comparisons](../RE-009-i3910-storage-integration/baseline/)
and compares portable compiler records against the saved evidence.
[repeat.log](repeat.log) gives a separate link with different addresses.
The auxiliary builds in [alternatives.py](alternatives.py) only compare
the stated call encodings and immediate helper bodies. No runtime
checkpoint, full Storage or whole-ELF equivalence is established.
