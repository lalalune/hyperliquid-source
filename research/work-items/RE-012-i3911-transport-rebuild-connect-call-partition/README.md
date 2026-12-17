# RE-012 #3911: connect-poll call partition across unequal compiler extents

Component: transport. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Status: partial static observation, **not a new build or identity result**.
No gate, registry, prior evidence or Rust implementation is changed.

## Question and increment

The existing [connect-poll packet](../RE-012-node115-connect-poll/README.md)
compares normalized instruction text, replacing direct call destinations and
RIP displacements. Does its 2,066-byte compiler output at least preserve the
2,009-byte target's repeated call-destination relationships?

Yes, after an explicit four-call cleanup-block permutation. [calls.json](calls.json)
records all 53 calls on each side, original bytes, operand fields, destination
coordinates, and actual target dynamic relocations. Forty-six statically
resolvable calls partition into 23 corresponding destination classes, with no
class split or merge. Seven calls (six register calls and one `[rax]` call)
remain opaque. In particular, `[rax]` is not interpreted as a RIP-relative slot.
This closes a missing operand-level check in the previous text comparison;
it does **not** prove the 23 source callees are implementations of target callees.

Native zero-based call ordinals 24,25,26,27 correspond to source 25,26,27,24.
The target puts success-label release, old-stream destruction and installation
before error-label release. The source lays out error-label release first.
[cleanup.txt](cleanup.txt) retains the small branch region that supports this
correspondence. All other call ordinals correspond directly. No bytes are
patched, padded, transplanted or masked. Destination-class correspondence is
an inference supported by these block roles, not an address identity claim.

## Bounds, relocations and controls

The replay authenticates the complete ELF and independently decodes `.eh_frame`
records, requiring exactly `0x5ab2680..0x5ab2e59`. It decodes every byte of that
FDE. It authenticates the complete archived compiler body with SHA-256
`232768be2cec20fa11a7129aac2e69752e66e61b5ea5702333655bbfdb563905`.
The source is the prior packet's retained linked compiler output, not newly
compiled output. Its original linked VA is unavailable: source destinations
are signed offsets from an unknown function base, including external slots.
Only equality relationships survive that missing base.

Target RIP slots retain relocation type, symbol, addend and raw slot bytes.
Relative relocations are resolved and target direct/relative callee FDEs are
recorded when present. Imported symbols are retained without guessed addresses.
Source relocation records and symbol identities remain unavailable. Incoming
callers and coroutine dispatch xrefs remain in the linked prior tcp-client and
client-deadlines packets; this increment does not revalidate incoming xrefs or
claim a complete CFG. The reviewed catalogue still records both connect and
write as extent mismatches. Seed candidates explicitly supply no inferred
reference-address seeds.

The cleanup guard is independently checked at target `0x5ab2bf9` (`cmp r14d,2;
jae`) and source +`0x588` (`cmp r14d,2; jne`). Boundary tags 0,1,2 agree; 3,
`0x7fffffff`, and `0xffffffff` differ. These are static guard controls, **not**
reachable runtime fixtures. Proving the completion-tag domain excludes those
values remains necessary before claiming branch equivalence.

Every one of the 92 rel32 operand fields across both bodies is independently
mutated, and the decoder must report a changed destination. Two additional
controls split a repeated class and merge distinct classes; both must be
rejected. The golden record checks exact bytes, offsets, relocations and
boundaries, not only a successful partition count.

## Reproduce and observed results

From the repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools plus the repository `fde_extents` parser:

```sh
p=research/work-items/RE-012-i3911-transport-rebuild-connect-call-partition
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates calls.json; ordinary replay compares it exactly and also
rechecks cleanup.txt. [verification.txt](verification.txt) preserves two passing
runs. `make doctor verify` passed, with verbose output retained under ignored
`work/worker8-doctor-verify.log`. No captured code, futures, sockets or services
were executed. Full-suite/catalogue validation belongs to the coordinator.

The requested fresh offline build was attempted with two jobs:

```sh
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/worker8-connect cargo +1.95.0 rustc \
  --manifest-path research/work-items/RE-012-node115-connect-poll/Cargo.toml \
  --offline --locked --release -- -Ccodegen-units=1
```

It failed with exit 101: `no matching package named tokio found`, location
`crates.io index`. Repository vendor inspection found 24 of 30 locked registry
packages. Missing: errno 0.3.15, signal-hook-registry 1.4.9, redox_syscall 0.5.18,
wasi 0.11.1+wasi-snapshot-preview1, windows-link 0.2.1, windows-sys 0.61.2.
No dependency downloads, lock changes or fabricated replacement crates were
used. The exact build error is retained in verification.txt.

The initial `git pull --ff-only origin main` failed with exit 1:
`fatal: fetch-pack: invalid index-pack output`. The subsequent `timeout 45 git fetch origin main` exited 124 without output.
Thus latest-main freshness could not be established. Overlap review covered
all available local packets, including the closer connect-poll result and the
later stream-connect/drop work. No push was attempted.

## Remaining work

Restore the exact locked dependency set through an authorized mechanism,
rebuild the existing driver, retain linked symbols and object relocations,
then bind the 23 source destination classes to actual helper bodies. Recover
the seven indirect targets and prove the completion-tag invariant. The full
connect/write extents, switch data, TLS layout, unwind equivalence and whole-node
identity remain open. This packet makes no normalized-byte or coverage claim.
