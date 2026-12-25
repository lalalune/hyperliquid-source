# RE-012 #11361 · Compact ust to userRole on #115

Base bf0aa906413e5f939677e90712503e713629347f, Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

After agent, vault and sub-account misses, can the compact Exchange image
supply a fresh userRole response for zero or one ust row?

The supplied lalalune #11361 acceptance task remains valid. Its historical
handler list is stale. For example src/hl-node/src/http_server.rs now handles
delegations and conditional userFees. Its userRole branch still requires
Some from NodeEngine::user_role (engine.rs), which ends after the sub-account
lookup. A miss falls through to unsupported. Separately the existing
info-api handler uses snapshot.user_roles and defaults absent entries to
Missing. Neither path there imports compact ust for this decision.

## Observations

[RE-012-i11361-user-role](../RE-012-i11361-user-role/README.md) established
the higher priorities and stopped at ust. [RE-009-i11359-compact-locus-ust](../RE-009-i11359-compact-locus-ust/README.md)
established the compact checkpoint reader for reduction. This packet joins
those results to the actual InfoApiServer::handle_post and compares its
output with the interpreted native lookup and writer, including a populated
case where the unfilled API snapshot would default to missing.

See offline.log for selected disassembly within ELF FDEs and raw comparisons.
Calls at 0x2a55634 and 0x2a557c6 enter 0x2b7cdb0. The wide serializer
references ust at 0x929376 and selects +0x14d8. The fresh lookup reads
length at +0x14e8 and singleton rows at +0x14e0. It compares 16 bytes at
row +0x48 and four at +0x58. Empty or unequal sets tag 0, equal sets
tag 1. The compact visitor 0x46a4900 independently reads length and pointer
at table +16 and +8, advances to +0x48 and strides by 96. The capture
table identifies compact child 0.4 at +0x968. These are distinct bases.

## Inference and limitations

For this subset the same dense key supplies membership in either layout.
consumer.rs takes a fresh snapshot, compact bytes and borrowed allocations
and inserts User without replacing any prior higher role. The harness
supplies empty higher maps and synthetic height 41, with the same dense
allocation in both views. The value decoy places a second address at +8.
Each flip toggles bit 7 in one query byte. The Rust harness passes raw JSON
to the in-process handler. The comparison interprets the whole lookup with
empty agent and vault helpers, then 0x2ee27b0 with a preallocated vector,
ELF relative relocations and a modeled memcpy at 0x64df508. Only JSON bytes
are compared against target output. HTTP 200 is checked locally. No masks.

Admission checks are local. Missing allocation, short row, stale height,
multiple rows and extreme length decline the projection. This presumes
a trusted compact capture, complete higher-role state and valid row values.
No general checkpoint validation, indexed lookup, cache, synchronized
import, hl-node route change, EVM or operations coverage is claimed.
No captured code was executed. No registerable implementation window
or gate change. The serializer already has a catalogue entry.

## Evidence

- Change types: non-ui
- Test results: Python 3.12.3, Capstone 5.0.7 x86-64 Intel, rustc 1.95.0
  (59807616e), cargo 1.95.0 (f2d3ce0bd). make doctor reported no Ghidra.
  make verify authenticated the artifact and imports then failed on the
  preexisting tools/elf_index.py packet digest. Full checks centralized.
- Proof of change: 24 exact replies, five local refusals and three detected
  one-bit mutations of key displacements and inequality branch in interpreter
  memory. Cargo reports an existing unused import in global-constants.
- Runtime logs: [offline.log](offline.log). Static offline only.

From repository root, replay with the command below. The script invokes
cargo +1.95.0 build --offline --locked -j2 --target-dir work/i11361-a/build
--manifest-path research/work-items/RE-012-node115-i11361-a/Cargo.toml
and runs only the source-built consumer.

```sh
p=research/work-items/RE-012-node115-i11361-a
mkdir -p work/i11361-a
TMPDIR="$PWD/work/i11361-a" python3 -B "$p/replay.py" >work/i11361-a/replayed.log
cmp "$p/offline.log" work/i11361-a/replayed.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
