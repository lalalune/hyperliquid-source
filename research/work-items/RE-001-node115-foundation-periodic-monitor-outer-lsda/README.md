# RE-001 #3906 · Periodic outer poll, FDE/LSDA residual evidence

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis and offline Rust 1.95.0 compilation only. Neither the
captured node nor a candidate binary was executed. No chain traffic was
generated. This packet supersedes no registration and changes no acceptance
gate.

## Result

The outer poll remains **unmatched and unregistered**. The authenticated target
FDE is `0x15d5b00..0x15d5cae` (**430 bytes**). The retained candidate FDE is
`0x3cd60..0x3cf35` (**469 bytes**). No byte-window registration is added. The
previously registered 955-byte timer and 126-byte wait-drop registrations are
outside this packet and were not changed or rebuilt for this investigation.

The target LSDA is `0x18236c..0x1823b0` (68 bytes, including three trailing
padding bytes), with 10 call-site entries and one `_Unwind_Resume` call. The
candidate LSDA is `0x153f8..0x15454` (92 bytes, including three padding bytes),
with 14 entries and two resume calls. Every nonempty action chain decodes to
filter `[-1]`; neither record has a typed type-table slot.

Target calls at function offsets `0x51`, `0x81`, `0x93`, and `0xa7` all use the
same cleanup landing pad, `0x19c`. These are the spawn, detachment, and drop
operations. The candidate splits corresponding operations among multiple
landing pads and has an additional early resume. This cleanup graph, rather
than a missing normal-path spawn/wait operation, accounts for the principal
additional tail structure.

The normal-path residual is also preserved as instruction evidence. The target
passes `rsp` as the spawn-result return slot and reads `rsp/+8/+0x10`; the
candidate passes `rsp+0x18` and reads `rsp+0x18/+0x20/+0x28`. Detached-handle
storage uses target `rsp+0x18/+0x20` versus candidate `rsp/+8`. The candidate
emits its wait-poll block before its spawn block; the target emits spawn first.

The 314-byte same-position, non-relocation prefix difference is only a
diagnostic for unequal extents. It is **not** an alignment, relocation-qualified
match, or equivalence claim. No identity claim is made without a complete
430-byte body, every relocation destination, and the complete FDE/LSDA.

## Narrow source-shape controls

Each probe retains the established spawn-before-wait behavior and uses the
same remapped driver, optimization flags, allocator dependency directory, and
separate Tokio dependency directory as the retained candidate.

| Probe | Outer bytes | LSDA sites | Result |
| --- | ---: | ---: | --- |
| Baseline | 469 | 14 | Unmatched |
| `#[inline(always)]` `JoinHandle<()>` drop helper | 472 | 14 | Three bytes larger; 311 non-relocation prefix differences |
| Immediately executed spawn block | 469 | 14 | Body and LSDA identical to baseline |
| `match` binding around spawn result | 469 | 14 | Body and LSDA identical to baseline |
| Named delay followed by `delay.await` | 469 | 14 | Body and LSDA identical to baseline |

Thus these spellings do not reproduce the target's shared cleanup site or stack
slot coalescing. The helper changes the body but does not consolidate the 14
cleanup entries. The source spelling remains non-unique where bodies are
identical.

The real check callback, original caller ownership, and the source construction
responsible for the target's cleanup/stack layout remain unknown.

## Evidence and replay

`evidence.json` binds the authenticated target, retained candidate, and each
probe to binary/body digests, complete FDE records, raw LSDA bytes, decoded
call-site maps, function-relative call/landing-pad disassembly, and stack
accesses. Candidate object relocation fields are retained. `probes/` preserves
each exact `production.rs`, compiler command list, build log, and result.

`replay.py` rederives the target FDE/body/LSDA from the authenticated ELF,
independently decodes every raw LSDA record, re-disassembles every retained
body, checks the shared target cleanup and resume counts, and enforces all
negative controls. The focused unit tests mutate bodies, raw LSDA, decoded
sites, calls, relocation offsets, and probe source digests to verify rejection.

```sh
p=research/work-items/RE-001-node115-foundation-periodic-monitor-outer-lsda
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_periodic_monitor_outer_lsda_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Second link layout from the locked Cargo builds

Rebuilding the four probes on the dependency graph in the parent monitor
packet stopped at `helper: rebuilt evidence drift`. The linked function moves
from `0x3cd60` to `0x3e740`. The executable hashes, symbols and displacements
differ. For all four probes, two independent builds using the dependencies
below produced identical complete result files. Each unrelocated function
hash, relocation position, width, kind and addend, raw exception table, stack
access and call-edge sequence still agrees with the submitted probe. The
314 and 311 non-relocation differences remain. The alternate link layout
does not establish the cause of the compiler differences or qualify a body.

[locked.json](locked.json) keeps the other linked bodies, graph, relocation
fields, raw differences and full result file hashes. The original captures
and logs remain intact. The replay accepts either exact record. The build
requires a fresh output directory to protect existing captures.

```sh
base=research/work-items/RE-001-node115-foundation
p=$base-periodic-monitor-outer-lsda
w=$(mktemp -d "$PWD/work/outer-lsda-XXXXXX")
CARGO_TARGET_DIR="$w/alloc" cargo +1.95.0 build --offline --locked --release --lib \
    --manifest-path "$base-occurrences/Cargo.toml"
CARGO_TARGET_DIR="$w/tokio" cargo +1.95.0 build --offline --locked --release \
    --manifest-path "$base-supervision/Cargo.toml"
python3 -B "$p/probe.py" --check --output-root "$w/probes" \
    --allocator-deps "$w/alloc/release/deps" --tokio-deps "$w/tokio/release/deps"
```

## Repository check

`make catalogue-check` reports the pre-existing stale generated file
`research/catalogue/byte-coverage.json` on this base. No registration or
catalogue input changed, so unrelated generated churn is not included.

The checked-in result is durable negative evidence. Do not register
`0x15d5b00..0x15d5cae` on the basis of these probes. New code is MIT;
dependencies retain their upstream licenses.
