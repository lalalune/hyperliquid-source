# RE-001 / #11364 / #3929 — history split and round-drop unwind

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Worker 13; changes restricted to this new
packet. No coverage credit, registry change or full-scope gate change.

## Bounded question and result

Do the two independently reconstructed `L1Map::split_off` variants and the
ABCI round-drop variants reproduce their complete function-level unwind and
LSDA records? **Yes** for the four selected complete bodies:

| Role | Address | Body bytes | LSDA bytes | Result |
|---|---|---:|---:|---|
| split, first variant | 0x2dd1b80 | 1333 | 57 | equal |
| split, second variant | 0x4de5ad0 | 1390 | 57 | equal |
| round drop, first variant | 0x2dfa610 | 511 | 65 | equal |
| round drop, second variant | 0x56366a0 | 541 | 73 | equal |

The prior `RE-009-node115-abci-history-split-off` packet established code
matches but explicitly left unwind and LSDA untested. The bulk comparison
listed these addresses as `not-built`, with no entries in `results.tsv`.
`novelty.txt` preserves the focused open row and inspected HEAD. No watcher,
w11 list-family or reserved target is repeated. This is new metadata comparison
for established code, not a claim of newly recovered source semantics.

The split functions are first-party foundation map logic used by ABCI;
the round drops are compiler glue instantiated by ABCI. Ownership follows the
previous code-bound caller evidence, not an unwind record alone. The two round
drops selected here are called only by `apply_block` in that prior evidence.

## Observations

`raw-target.json` preserves complete target code, FDE and CIE bytes and LSDA
addresses. `results.json` preserves both decoded records, complete LSDA bytes,
call-site tables, personality and types. Every compared range, CFA program,
CIE, personality, LSDA and type entry matches; no terminal-padding exception
is needed. Symbol sizes equal both target and source FDE ranges.

The first split variant has cleanup pads at function offsets 1244, 1249 and
1278 and an action-bearing pad at 1327. The second variant has corresponding
pads at 1301, 1306, 1335 and 1384. `landing-pads.txt` retains focused native
disassembly (trailing output whitespace removed). The four complete call-site tables are in `results.json`.
The round variants have different LSDA extents and different cleanup coverage;
they are compared independently, without sharing or truncating either table.

`selected.json` is the exact focused subset of the earlier compiled records,
including field and callee bindings. `inputs.sha256` pins only necessary input
files, including the complete #115 digest and three independent MIT probe
sources. No mutable full registry, generated catalogue or historical Git
object is required. New test code is MIT; rustc's standard library retains its
upstream license. No existing source or evidence file is modified.

## Comparison rules and controls

The no-argument `replay.py` rebuilds the local Rust probes using rustc 1.95.0,
edition 2024, opt-level 3, overflow checks, sixteen codegen units and ThinLTO.
Only the newly built Rust test executable is executed. Probe objects and the
captured ELF are parsed statically. Versions are in `tools.txt`.

Complete body size and source/target hashes must match the focused records.
All bytes outside real ELF relocation fields remain exact. Relocation offsets,
widths, kinds, addends and source symbols must match. Each four-byte signed
operand must resolve by `start + offset - addend + operand` to the recorded
address; recorded GOT destinations are also checked. Every byte of every
operand is individually changed and rejected by the exact destination rule.
Every unmasked code byte is individually changed and rejected. Only actual
relocation fields are masked; no arbitrary immediate or branch is ignored.

Unwind link-time addresses are resolved by the shared pinned comparator:
CIE personality and LSDA pointers are normalized, and exception type pointers
are compared by resolved identity. Other metadata remains exact. All matching
code candidates with FDEs must agree; metadata mismatches are not filtered out.
Each compared metadata field has an independent corruption control. Every
proper prefix of each LSDA is rejected, along with bad encodings, an invalid
call-site extent, cyclic action links and an incorrect FDE augmentation width.
Zero-valued CFA operands, including fixed-width and expression operands, stay
significant; truncated ULEBs, fixed fields, blocks and unknown opcodes fail.

Four newly authored Rust tests exercise the imported code-bound implementation:
empty and wrapped rings, both sides of the strict 32-row tree demotion boundary,
maximum keys, and moving/dropping values exactly once. These are offline source
harness tests, not captured runtime observations. No invalid Rust value is
constructed. Metadata corruption is tested on byte buffers instead.

The focused earlier replay also passes and rejects all six original source
mutations: demotion at 31, inclusive lower partition, missing upper demotion,
reversed demotion order, changed row offset and changed unwind ABI.
`focused.log` preserves its full results and open callee distinctions.

## Replay and checks

From repository root, with no required arguments:

```sh
python3 -B research/work-items/RE-001-i11364-w13n13-split-unwind/replay.py
python3 -O -B research/work-items/RE-001-i11364-w13n13-split-unwind/replay.py
```

Both pass (`offline.log`, `optimized.log`). An isolated copy at a second absolute
root also passes (`isolated.log`) with byte-identical `results.json`. Recreate it
with the following repository-root command; only the packet and its necessary
pinned input files are copied:

```python
from pathlib import Path
import shutil, subprocess
root = Path.cwd()
p = root / 'research/work-items/RE-001-i11364-w13n13-split-unwind'
isolated = p / '.build/isolated-root'
for line in (p / 'inputs.sha256').read_text().splitlines():
    _, name = line.split('  ', 1)
    dest = isolated / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(root / name, dest)
dest = isolated / p.relative_to(root)
shutil.copytree(p, dest, ignore=shutil.ignore_patterns('.build', '__pycache__'),
                dirs_exist_ok=True)
subprocess.run(['python3', '-B', str(dest / 'replay.py')], cwd=isolated, check=True)
assert (dest / '.build/results.json').read_bytes() == (p / 'results.json').read_bytes()
```

Additional checks on the assigned repository snapshot:

```sh
python3 -B research/work-items/RE-009-node115-abci-history-split-off/record.py --out research/work-items/RE-001-i11364-w13n13-split-unwind/.build/focused
python3 -B -m unittest tests/test_abci_history_split_off_115.py
make doctor verify
make reproduce
```

Five focused Python tests pass. Doctor reports analysis ready, not exact rebuild
ready; Ghidra is unavailable. Logs retain actual outcomes. Full unsharded tests
were not run per assignment. `initial.log` preserves the initial replay adapter
failure: a GOT destination was already a hex string and must not be passed to
`hex()` again. The packet-local adapter was corrected; the shared comparator
was not changed. The pre-existing untracked w11 packet remains untouched.

## Assumptions, limits and next step

Existing Rust source semantics and the source-shaped type names are reused,
not independently rediscovered here. Other source can produce these bodies.
The original split caller/ABI wrappers and actual codegen-unit boundaries are
not reconstructed by this comparison. The earlier nearby inlined-search
candidates 0x2dd0b50 and 0x4de4a60 remain unmatched and were not credited here.
Opaque outcome/row drops, differing `NodeRef::split_off` and `dying_next` bodies,
and absent standalone drop symbols retain their previous gaps. Exact destination
bindings do not establish recursive callee identity. Source tests use the system
allocator; they do not validate the captured allocator or target execution.
No captured binary ran; no networking occurred. Whole-node identity, whole-ELF
placement and integrated behavior remain open. Next work should close a callee
or one of the unmatched inline variants, not repeat these metadata records.

## Evidence

Change types: non-ui

Proof of change: newly rebuilt, complete code-bound unwind/LSDA comparisons for
both split and round-drop variants, with exact operands and corruption controls.

Test results: normal, optimized and isolated replays; four Rust tests; five
focused Python tests; six focused source controls; repository checks in logs.

Runtime logs: offline Rust test and static comparison logs only.
