# RE-001 #11387 / #3929: logger guard release, complete Rust recovery

Component: foundation, logging/error-path dependency integration. Target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator snapshot `a644eaae7`. Independent source and replay: MIT.
Only this new packet is changed. No acceptance gate or numerical credit requested.

## Bounded result and ownership

The previously unregistered complete FDE at ELF VA `0x4740f60..0x4740f94`
releases a two-word guard. Independently authored `candidate.rs` reproduces
all 52 bytes after applying its single compiler-emitted GOT relocation.
There are no masks, copied machine-code implementations or assembly inserts.
The comparison preserves the complete terminal return and all branch targets.

The direct call at `0x474079f` comes from the cleanup path of the existing
log4rs `Logger::enabled` attribution at `0x4740700`. That caller also inlines
the same debt-clear/reference-decrement sequence on its normal path. The
focused existing record is preserved in `caller-record.json`; its complete
178-byte target extent is independently checked. This supports calling this
a logger guard-release helper, with arc-swap-style debt semantics. It does
not establish the original Rust type name or unique dependency release.
The existing residual twin census lists the address but supplies no Rust
reconstruction. The current window registry and all shards had no overlapping
registered window when inspected. The previous worker result at `0x47407c0`
is a different error callback and is not repeated here.

## Observations and interpretation

`observations.json` retains exact target bytes, full artifact digest, actual
`.eh_frame` FDE extents/offsets, caller edge and helper digest. `target.asm`
is GNU objdump's complete focused disassembly (line-end whitespace stripped). Coordinates are ELF VAs;
FDE offsets are section-relative offsets reported by pyelftools.

Observed operations:

- Read guard word +8 and clear it before any branch. Zero skips debt handling.
- For nonzero debt, atomically compare its word with guard word +0 plus 16.
  Replace it with 3 on equality, and return without decrementing the count.
- Otherwise atomically decrement the allocation's first word. Return if the
  result is nonzero; tail-jump through GOT `0x64eaf50` if it reaches zero.
- The GOT's R_X86_64_RELATIVE relocation resolves to `0x474b3f0`. Its complete
  417-byte FDE digest is checked, but its semantics are not reconstructed here.

The Rust candidate gives those words a pointer plus nullable atomic-reference
layout. Tests supply valid, aligned storage. SeqCst compare-exchange,
Release decrement and Acquire fence are a compatible Rust model; x86 bytes
alone do not uniquely recover all original Rust memory-ordering choices.
The slow-release external has the observed Rust one-pointer calling contract;
its test replacement records entry and verifies the cleared debt and zero
count. It does not simulate allocation destruction or prove helper closure.

## Replay and controls

Run at repository root, with installed rustc 1.95.0, Python, pyelftools and
Capstone; no Cargo cache, network, other packet or historical git object needed:

```sh
python3 research/work-items/RE-001-i11387-w16n27-logger-guard-release/replay.py
(cd research/work-items/RE-001-i11387-w16n27-logger-guard-release && sha256sum -c MANIFEST.sha256)
```

Build: `rustc +1.95.0 --edition 2024 -C opt-level=3 --crate-type lib --emit=obj`.
Exact tool versions and output hashes appear in `offline.log`. The sole object
relocation is R_X86_64_GOTPCREL at offset 47, addend -4, symbol `release_slow`.
Resolution uses the observed GOT slot, not the helper address directly. Raw
object bytes differ only at offsets 47–50. Full linked-body SHA-256:
`9c919f28daefad5a8c04d7fc1668676f4a59feb62f8645053b846e4306d8f26a`.

The replay rejects a one-bit corruption at each byte of both comparison
operands, truncated/extended extents and a redirected GOT slot. Fresh compiler
builds with changed sentinel (4), data offset (8) or decrement (2) fail the
body comparison. Behavioral fixtures cover no debt, successful payment,
failed payment against 0/3/MAX/other pointer, and reference counts
1/2/3/MAX: 24 combinations. Adjacent allocation words stay unchanged.
These expectations follow the decoded target branches; captured code never
runs. Concurrency schedules, invalid pointers and actual destruction are
outside these tests. Initial test compilation failed on an overlong borrow;
`initial-test-failure.log` preserves that negative result. The final candidate
uses an explicit guard lifetime and tests use local atomic storage.

Two isolated roots at different depths contain only this packet and the exact
target. Python checks the supplied source/record hashes independently, then
compares fresh unlinked and linked body hashes across both roots. `isolated.log`
records the result. No mutable registry hash or machine-specific Cargo path is
used as permanent proof.

## Checks and remaining gaps

`make doctor` reports static analysis ready, exact rebuild not ready.
`make reproduce` passes. `make verify` is blocked on the pre-existing
`src/net-utils/src/channel.rs` packet digest mismatch; the coordinator also
reported an `l1_map.rs` conflict, but verification stops at channel.rs here.
No shared source or old manifest was touched. The unsharded full suite was not
run. `make catalogue-check` also fails on existing comparison evidence lacking a hash pin
(`ValueError: Comparison evidence must be hash-pinned`). No registry edits are
in this change. Focused replay, packet manifest and `git diff --check` are the checks for
this packet; see `checks.log` for final status.

This recovers one complete native function, not the enclosing startup or
logging implementation. Exact log4rs/arc-swap release and feature selection,
private-fork exclusion, startup reachability, slow-release helper semantics,
unwind-table equivalence and whole-node equivalence remain unresolved. The
caller attribution is inherited supporting context, not a new version proof.
Next bounded question: recover `0x474b3f0` with its destructor and allocation
contracts, then close the guard's slow-release path.

For an independent isolated replay (choose two fresh absolute directories
under this checkout; the target is linked as immutable input):

```sh
packet="$PWD/research/work-items/RE-001-i11387-w16n27-logger-guard-release"
target="$PWD/artifacts/node/115/hl-node"
for root in "$PWD/work/release-check-a" "$PWD/work/release-check-b/deeper"; do
  mkdir -p "$root/artifacts/node/115"
  cp -R "$packet" "$root/packet"
  ln "$target" "$root/artifacts/node/115/hl-node"
  (cd "$root" && python3 packet/replay.py)
done
```
