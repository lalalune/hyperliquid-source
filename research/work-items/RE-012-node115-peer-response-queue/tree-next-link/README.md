# RE-012 #3927 · Which failure calls belong to the peer tree step?

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision deced99b0d84b428922b462becbb12f25383f968.
This extends the [selected peer queue](../README.md) comparison with the
rust-alloc iterator already built by [child status](../../RE-012-node115-gossip-child-status/README.md).

## Evidence

Change types: non-ui

Proof of change: Both direct calls at image VAs 0x5acbb63 and 0x5acbcc3
reach the complete [0x5135900,0x5135b24) FDE. Each checks rax for
exhaustion before comparing byte [rdx+8] to one. The iterator checks
remaining length at +0x40 before checking the front state. A nonempty
iterator missing state 1 at 0x5135911 branches to 0x5135b15. When
climbing past a node, a null parent at +0xb0 branches at 0x5135a0a
to 0x5135b06. These are distinct internal invariant failures. Neither
establishes an error reachable by any particular wire input.

The previous comparison recorded destination addresses but left four
fields unlinked. The new placement takes both location pointers and
the common GOT slot from 0x4e36a30 and 0x4e36a3f in a separate FDE.
Match the complete compiler Location records plus their relocated
file bytes against that pair. This discriminates navigate.rs line 161
column 36 (front state) from line 534 column 47 (parent). The two
compiler references to Option::unwrap_failed use the sibling slot.
Its RELATIVE addend leads to 0x1680c10, independently matched against
the 25-byte sysroot-call-link witness including the 43-byte message
reference and next panic slot. This relies on shared data placement
across the two functions. Other copies exist in the ELF.

Test results: Two clean child probe builds produced the registered
548-byte source hash and identical bindings. A separate static
function-pointer experiment with a four-byte key and (u64,bool) value
gave 516 bytes and was rejected on extent. The selected probe gives
532/548 raw positions before linking and 548/548 after applying only
the object PC32 and GOTPCREL fields as S−4−P, no masks. Each shifted
address, swapped locations and a prologue change failed equality.
Four offline peer queue release tests passed.

Runtime logs: [offline.log](offline.log) retains source and target bytes,
FDEs, caller slices, two-build results, relocation names and controls.
No captured software ran.

## Reproduce

From the root, use the [append build](../append-link/README.md) to
produce work/qa with the locked allocator. Use Python 3.12.3, binutils
2.42 and Rust 1.95.0 (59807616e) on Linux x86-64. Retain the upstream
Rust MIT/Apache-2.0 terms. The existing child build uses its pinned
manifests, release ThinLTO, opt-level 3, unwind and overflow checks.
Only its three-codegen-unit iterator enters this comparison.

```sh
p=research/work-items/RE-012-node115-peer-response-queue/tree-next-link
for d in work/child3927a work/child3927b; do
  DEPS_DIR=work/qa/x86_64-unknown-linux-gnu/release bash research/work-items/RE-012-node115-gossip-child-status/build.sh "$d"
done
python3 "$p/check.py" work/child3927a work/child3927b | diff - "$p/offline.log"
cargo test --offline --locked --release --manifest-path src/node115-peer-queue/Cargo.toml
```

## Controller and remaining scope

Upgrade existing node115-gossip-dep-child-status-5135900 with linked.hex,
encoding hex, offset 0, length 548, relocations null, evidence offline.log,
source SHA-256 `0a7c7af14b4fadc3278e4580008f2002d27282c6381f304013edad9d106e087e`.
One linked raw-equal shared dependency, no additional interval or gate.
No claim on transitive panic behavior, unwind metadata, private type
identity or whole ELF. Next compare the actual mixed ring/tree filter
and vector growth at 0x5acbae0 against compiled Rust.
