# RE-005 #3912 · Which Action payload writer references survive linking?

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`. Addresses are original ELF VAs,
ends exclusive. Static comparison only. No gate or new coverage requested.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

The [RE-010 serializer packet](../RE-010-alt-action-serializers/README.md)
left all operands masked. Of 75 literal-backed Action records from 0x24064f0
through 0x2413d30, 67 reproduce in two build configurations. We reserve 19
writers as witnesses (17 reproduced plus two earlier literal sources). Six
other unreproduced records stay out. [Results](comparison.json) list all
eight misses, all witness starts and each measured FDE, CIE, LSDA, raw
difference offset, xref and unresolved relocation. Fields align by offset with
RE-010 records. Each peer pair gives caller VA and operand offset.

| 50 distinct existing FDEs, 26,731 bytes | Before | After |
|---|---:|---:|
| Raw-equal bytes | 23,616 | 26,608 |
| Raw-equal bodies | 0 | 29 |
| Equal only outside compiler fields | 50 | 21 |
| Four-byte masks | 883 | 39 |

For example, the 633-byte SubAccountTransferAction at 0x240cd90 advances
from 550 equal bytes to 633. Its +566 and +623 fields resolve to 0x6433bb0
and 0x6430190. Both have RELATIVE path references to 0x449ad3 and a path
length of 59, with line/column pairs (664,42) and (2032,9) in serde_json
ser.rs. SpotSendAction [0x2413710,0x24139e0) goes from 631 to 720 bytes.
Its +276 field selects the four-entry table at 0x5ec890 and +679 calls
0x2458a00. [Offline output](offline.log) includes the full disassembly of
this writer, build results and controls.

## Inference and comparison

[links.py](links.py) uses the pinned RE-010 harness and independent
`src/node115-alt-trading-action-serialize` implementation. We match complete
STT_FUNC bytes, relocation shape, shortened name and referents back to
the unlinked archive. [symbols.json](symbols.json) retains every compatible
full writer symbol and its ordered symbol operands, grouped by build.
This avoids treating all SerializeMap::serialize_entry instances as one.
The two clean runs gave identical alternatives. An exploratory inline-maps
16-unit build is excluded from the final comparison.

The grouping and witness selection followed exploratory disassembly. The
replay tests transfer within known records, not blind identification of
previously unknown types. For each symbol operand take all witness sites
sharing a possible full symbol, relocation kind and build. Require a single
destination among observed sites. Alternatives without a witness give no vote.
For a panic Location use the following panic import as the role. Validate
witness code and literal/table contents. A literal without a peer needs one
occurrence in .rodata or one in the busiest witness literal page and its
successor (minimum three bytes). Tables require one aligned position giving
every compiled arm offset. These are placement hypotheses. Every prediction
is fixed before comparison, and any refutation fails replay.

All 456 PLT32, 60 GOTPCREL, 302 literal, 18 Location and eight table
predictions match. We encode S - P - 4 at the compiler fields. Overwriting
all 50 measured .text extents with ff leaves all predictions unchanged.
Shifting each predicted destination by eight fails 844/844 times. Flipping
an instruction bit fails 50/50 comparisons. The upstream tests cover wrong
bounds, keys and table arms. Reused bodies are excluded.

## Reproduce

The RE-010 harness changed after the comparisons. In particular,
0x2406da0 and 0x2413520 joined the archive in the later separate-unit
search. They are excluded here. The 75 original records are unchanged.
For all packets that use
these builds, extract the original Rust inputs in a separate build
tree before running the build commands. From the repository root
after committing the packets, one way to prepare that tree is

```sh
git worktree add --detach work/serializer-inputs HEAD
cd work/serializer-inputs
git restore --worktree --source=9ec94ebe8c5074ae5235f28b9daeb4e90b301593 -- \
  src/node115-alt-trading-action-serialize research/work-items/RE-010-alt-action-serializers
```

Use that tree only for Rust compilation. Replay the resulting objects
against the current archive in the original checkout. Use the current
tree for catalogue checks.


From repository root, Linux x86-64, Python 3.12.3, Rust 1.95.0, LLVM 22.1.2.
The optional build uses new directories, Cargo offline and locked, ThinLTO,
opt-level 3, overflow checks, save-temps and the RE-010 fixed symlink.
Use the same command with a second empty directory for repeatability.

```sh
d=research/work-items/RE-005-action-payload-links-24064f0
python3 -B "$d/links.py" --build work/action-links-clean
python3 -B "$d/links.py"
python3 -B -m unittest -v tests/test_alt_action_serializers_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

## Remaining gaps

35 symbol and four literal fields remain masked. No LSDA is present on
the 50 target FDEs. CFI equality, helper internals, GOT contents, vtables,
full linked data identity and the component denominator remain open.
Next compare the serialize_field helpers called by 0x2407270 and 0x2409e80
using their own compiled symbols and full FDEs.
