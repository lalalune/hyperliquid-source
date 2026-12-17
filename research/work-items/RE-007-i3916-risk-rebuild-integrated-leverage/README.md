# RE-007 #3916: reconcile integrated leverage lookup with the proven body

Component: risk. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `b659f4b9efc79b7f76fd80ae79360d08b696bdea`.
New MIT change: `src/clearinghouse/src/margin_tiers.rs`, existing risk crate.

## Gap and result

The current integrated `tier_for_leverage` used reverse `find`, compiling to
882 bytes. The older standalone `risk-tier-by-leverage` packet already had
a matching 895-byte loop, but its probe now duplicates `DoubleEndedIterator`
implemented by the integrated module and its manifest references a stale
module hash. The `risk-rebuild-leverage-tier` packet intentionally records the
882-byte mismatch. Neither former packet is edited or relabelled here.

This increment transfers the already established loop to the actual integrated
method, and validates that method rather than another standalone substitute.
It resolves integration/code-generation drift, not a newly discovered rule.
The baseline is freshly compiled from Git and retains its 882-byte mismatch;
two fresh candidate builds produce the complete 895-byte target body, with
879/895 raw bytes equal and 879/879 outside the four recorded disp32 operands.
Zero fully raw-equal bodies; one relocation-qualified body; zero new unique
coverage. The earlier registered window already covers this address. No gates
or catalogue records change.

## Static evidence and assumptions

Original ELF VA `0x38b4f80..0x38b52ff`, end exclusive. Authentic FDEs validate
this extent and caller/fallback/helper boundaries. The replay checks all direct
CFG branch destinations against instruction starts. Source symbol extent and
source FDE both cover the entire body; the FDE instruction stream agrees.
CIE, LSDA and final unwind integration remain outside that comparison.

Caller `0x447fe90..0x44810cf` loads a u32 request and calls slot `0x64e9500`
at `0x447ff7b`, resolving to this helper. A null result reaches the first-tier
fallback through `0x64e94f8` at `0x447ff91`. Compact original caller bytes and
verified ranges are in `observations.txt`; CFG, hashes, relocations and call
bindings are in `comparison.json`. The prior checks are reused with attribution,
not claimed as new observations. The seed catalogue has no entries and directs
analysis to these authenticated FDEs; fp-risk already registers this window.

The loop visits entries backward, accepts equality using the full unsigned
u32 request and returns the actual borrowed value; misses remain `None`.
It assumes valid Rust containers, ascending flat keys and valid NonZeroU8
values. It does not require monotonic leverages. No native malformed pointers
are created. Corruption controls alter comparator inputs and safe Rust source.

The only normalization is four compiler-recorded 4-byte fields, addend -4:
PC32 at 868/883 to Locations `0x646ebf0`/`0x646e170`, GOTPCREL at 874/889
to `0x64df830`. Full compiler Location strings and line/column values agree;
the GOT resolves to unwrap_failed at `0x1680c10`. Normal-path calls are absent.
No target bytes are inserted into compiler output. `compiler.hex` is raw
unlinked output. Panic body, allocator/container dependencies and whole-ELF
identity are not closed by these bindings.

## Replay and checks

Run from repository root, no arguments, no network or captured execution:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-integrated-leverage/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/worker24-integrated-cargo \
  cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --lib
make doctor verify > work/worker24-doctor-verify.log 2>&1
make reproduce > work/worker24-integrated-reproduce.log 2>&1
sha256sum -c research/work-items/RE-007-i3916-risk-rebuild-integrated-leverage/MANIFEST.sha256
git diff --check
```

The manifest uses repository-relative paths. Replay writes only under `work/`
and reuses the prior MIT comparison/semantic checks and forward-fold tests.
Rust 1.95.0 / LLVM 22.1.2, Linux x86-64, Python 3, pyelftools and Capstone;
compiler flags and full toolchain identity are recorded. Builds are sequential;
Cargo uses at most two jobs. Only reconstructed test binaries run.

Seven focused tests pass (all u8 thresholds and wide requests, empty/singleton/
internal trees, wrapped deques with every ring head, last eligible selection,
borrow identity). Nineteen comparison controls reject corrupted instructions,
CFI, caller operands, relocation referents and extents. Two compiled mutants
(strict instead of inclusive comparison; narrowing request to u8) fail the
same behavioral tests. The full clearinghouse library passes all 41 tests.
`make doctor` and `make reproduce` pass. `make verify` fails both before and
after this change on the existing stale margin_tiers.rs packet digest; this
failure is preserved, not bypassed. See `validation.txt` for exact outcomes.
The coordinator owns full-suite/catalogue validation and prior packet repair.

Remaining gaps: typed clone helper identity, panic/helper closure and full risk
identity. This repair does not make historical packets replayable against changed
shared source. Next reconcile their source snapshots without overwriting original
raw evidence, then pursue the unmatched typed clone helpers.
