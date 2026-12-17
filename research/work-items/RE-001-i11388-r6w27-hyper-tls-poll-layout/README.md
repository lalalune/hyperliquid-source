# RE-001 / #11388 / #3929: two hyper-tls poll layout gaps

Component: transport dependency / hyper-tls-fork. Worker 27, static Linux
x86-64 analysis only. Target node #115 SHA-256:
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses, not runtime addresses.

Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`.
Latest fetched main checked: `1183c359e4604db71899ca92b082cea5c0fc5e89`.
The target, archived comparison, harness and prior hyper-tls proof are unchanged
between these commits. Prior branch and packets were preserved.

Bounded questions: which comparisons actually change in the five residual
bytes at `0x16d82c0`, and what concrete region accounts for the larger
`0x294f520` poll? This packet adds static evidence; neither function is closed.

## Observations

Actual `.eh_frame` records independently give complete extents
`0x16d82c0..0x16d8ad1` (2,065 bytes) and `0x294f520..0x294fdc8`
(2,216 bytes). Every byte decodes linearly. Each has three computed dispatches.
The packet resolves the selected 5/4/4 entry domains into instruction boundaries
inside the relevant FDE. These are coroutine-state domains, not validation of
arbitrary state bytes. Table bytes and destinations are in `measurements.json`.

The archived hft2 public-source build from
`RE-002-i3929-harness-same-extent-census` still has 189 differing raw bytes
against the first FDE. Its 53 compiler relocation fields cover 212 bytes;
five differences remain outside them. No new masks or byte patches are applied.
The prior proof listed these instructions; this packet follows their arithmetic
through the later comparisons and checks the corresponding second target poll.
Let H = 2^63:

| Comparison expression | Archived hft2 | Both target polls |
| --- | --- | --- |
| First poll result pending test, constant plus LEA displacement | H+4 | H+4 |
| First result nested test after INC | H+8 | H+7 |
| Second poll result pending test, constant plus one | H+8 | H+7 |
| Cleanup comparison after ADD | H+3 | H+3 |
| Final result test | H+7 | H+6 |

The source MOVABS constants use H+7; both target polls use H+6.
The first LEA changes from -3 to -2 and cleanup ADD from -4 to -3,
compensating exactly for those two tests. The INC and second LEA +1 do not
compensate, and the final direct comparison also changes. Consequently this
is **not** a relocation-only discrepancy or a globally harmless immediate
substitution. Naming these values as precise Rust enum variants still requires
the matching dependency/type layout. Pending is an interpretation supported
by the paths storing outer result tag 4; the recorded instructions and numeric
expressions are the observations.

The cleanup regions immediately after copying the first handshake result are
42 bytes (`0x16d85fc..0x16d8626`) and 162 bytes
(`0x294f862..0x294f904`). The 120-byte expansion accounts numerically for
120 of the overall 151-byte difference, leaving 31 net bytes elsewhere.
The larger region saves the descriptor at object +0x100, writes -1, selects
0x160/0x240 using the low bit of the word at +0xe8, tests a field at the
selected base +0x44, calls `0x2a00a30`, conditionally calls `0x26ae520`, and
contains two references to the imported `close` slot `0x64dfe78`.
The smaller region calls `0x16fbe00` and has one reference to that slot.
This isolates a concrete cleanup/inlining difference to investigate in a
future source build. It does not assert those helper implementations equal
or prove the two cleanup paths semantically equivalent. Full call-site
operands and static destinations for these two FDEs are recorded, with
register/vtable calls explicitly unresolved.

## Source comparison and blocker

The prior candidate is an archived **public hyper-tls 0.5.0 rebuild**, not a
freshly reproduced build. Its source body hash is
`32a73b3b8ae46443382840cad33f486f51aa4afd4f991e64b9c29ee33a728dff`.
Replay hashes the archived census and body container and checks the selected
source/target hashes. No source bytes are copied into a reconstruction.

A fresh attempt used the existing committed
`RE-002-i3929-hyper-fork-tls-tracing-log-census/harness` and failed, exit 101:
Cargo's offline registry has no matching package named `hyper`.
`build-attempt.log` preserves the exact diagnostic. No download was attempted.
The existing manifest pins hyper 0.14.16, hyper-tls 0.5.0, Tokio 1.53.1,
tracing 0.1.41 with log, and release opt-level 3, overflow checks and ThinLTO.
No candidate for the second full extent was freshly compiled. Its 2,216 bytes
must not be compared as an aligned/truncated 2,065-byte window.

## Reproduce and checks

Run from repository root, with Python 3, Capstone, pyelftools and GNU readelf:

```sh
p=research/work-items/RE-001-i11388-r6w27-hyper-tls-poll-layout
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Default replay is read-only and compares regenerated measurements and excerpts
with the saved outputs. `--write` regenerates only those two packet files.
It authenticates the target, reads FDEs using `readelf --debug-dump=frames`,
decodes x86-64 with Capstone detail enabled, resolves RIP addresses and ELF
R_X86_64_RELATIVE/import slots, and compares archived full-body bytes.
Negative controls reject a dispatch into the middle of an instruction and
verify that changing a non-relocation immediate changes the residual report.
These are analysis checks, not execution tests of either poll.

Exact failed build command (no compiled program was executed):

```sh
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/$p/build" RUSTFLAGS='-C save-temps' \
  cargo +1.95.0 build \
  --manifest-path research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness/Cargo.toml \
  --release --offline --locked -j 2 > "$p/build-attempt.log" 2>&1
```

`make doctor` and `make verify` passed; verbose logs were redirected under
`work/`. Tool versions and replay output are retained in `tool-versions.txt`
and `offline.log`. Full suite/catalogue checks remain assigned to the
coordinator. No inventory/literal analysis or generated files changed, so
`make reproduce` was not needed. No target execution, services, networking
other than the authorized fetch, or registry mutations occurred.

## Limits and next question

No new raw-equal or relocation-qualified bodies, byte credit, or progress gate
is claimed. The two polls total 4,281 inspected bytes; that is an inspection
scope, not reconstruction coverage. Helper/call-target semantics, unwind CFG,
vtable/type provenance, data closure and whole-ELF equivalence remain open.
The immediate next build question is which licensed dependency/type layout
produces H+6/H+7 for the nested handshake result and the observed cleanup
inlining. The offline `hyper` dependency must first be made available by the
coordinator; this packet does not speculate about a private patch.

New analysis code and documentation: MIT, per repository license.
