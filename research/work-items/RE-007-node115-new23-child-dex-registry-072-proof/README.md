# RE-007 #3920 · #115 registry key snapshot and live recheck

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
Worker new23-child-dex-registry-072. Changes confined to this report,
verify.py, its stdout offline.log and MANIFEST.sha256.

## Question and prior evidence

Which map supplies the small callers of dex_registry_keys, and does the
consumer use the snapshot alone? RE-007-i3916-dex-registry-l1map-keys
lists the xrefs and compares the collectors. RE-010-node115-account-preparation
describes the larger 0x2a84e60 path and descriptor semantics. RE-008-ctr-flag-setter-115
lists the 0x558942a call. RE-001-node115-loc-edge-2a89057 and peers identify
the location. RE-007-node115-dex-registry-owned-inventory and identity-batch-3
still mark all three below unresolved. The seed catalogue has no inferred
address seeds. The byte catalogue has one start each for the two collectors
and none for these callers.

The existing b/Cargo.toml path dependency on ../l under
src/node115-dex-registry-l1map-keys leads to l/src/keys.rs and l1map.rs.
The child maps borrowed rows to copied u64 keys. The previous object's
two Iterator::next relocation symbols contain dex_registry_keys::keys::Value176.
The calls at offsets 95 and 467 in each collector select the same 551-byte
FDE within that copy. Serde, rmp, rmp-serde and serde_json are declared
dependencies. This path establishes no codec call. No new Rust or compilation.

## Observations and coordinator candidates

| Caller FDE start | Collector call | Per-key call | List pointer / length |
|---|---|---|---|
| 0x2a88c90 | 0x2a88f84 | 0x2a88fea | +0x7c8 / +0x7d0 |
| 0x55890d0 | 0x55893c4 | 0x558942a | +0x7c8 / +0x7d0 |
| 0x5589510 | 0x5589804 | 0x558986a | +0x1338 / +0x1340 |

Each 1087-byte caller references the clearinghouses.rs location at +0x3c7
on the bounds path. The zero-list branch goes straight to +0x212.
The other path saves the second argument and restores it before +0x212.
There the first argument's +0x6c8 word selects the iterator. NEG overflow
selects the tree, tag 0 or 1 from the root at +0x6d0. Otherwise tag 2
uses two ring slices with 184-byte stride, head +0x6d8 and length +0x6e0.
The iterator at rsp+0x38 feeds the collector, with output at rsp+0xf0.

At +0x2f9 the caller saves capacity, pointer and length separately.
Zero length skips the loop. Each iteration loads one u64 into RDX in
forward order, resets the descriptor through R9 to zero, clears ECX and
sets stack arguments 2 and 3. The consumer's six pushes and 0x138 frame
put those bytes at +0x170 and +0x178 after the return address.
Descriptor zero takes the +0x4e branch to +0x2f2 in each 1226-byte
consumer. It spills the key and checks the current +0x6c8 again.
Tree search 0x35bf460 takes the key address in RCX, ring search 0x4556410
in RSI. A zero result tag reaches +0x352, copying 20 bytes from the
second argument and forwarding key in RCX, mode 3 in R8D, R9D zero and
the two stack bytes. A null tree root or nonzero search result bypasses
that call. Both paths join at +0x419 on normal return. The call at +0x43c
uses the same target as the caller's earlier +0x16f call, now with R8D zero.
See offline.log for each distinct pairing. The loop advances by eight
regardless of the consumer return value. Capacity controls release with
size capacity times eight. The final two indirect calls pass base+0x670
and the second argument, then forward RAX as RDI.

**Inference.** These are candidates for a registry-wide key snapshot followed
by per-key conditional mode 3 and a move attempt. The snapshot fixes the
iteration set while live membership gates mode 3. The names follow the
account-preparation evidence. No claim that membership actually changes.
The third list layout disproved the initial single-layout assumption.
R8 entering the consumer is unspecified here. Value176 is a stand-in.
No source identity for callers, full helper semantics, unwind-path equivalence,
runtime behavior, new byte credit or gate change is claimed.

## Acceptance and replay

From repository root with the #115 FDE index, Python 3.11+, pyelftools
and Capstone 5.0.7, run

```sh
set -e
D=research/work-items/RE-007-node115-new23-child-dex-registry-072-proof
python3 research/work-items/RE-007-i3916-dex-registry-l1map-keys/verify.py
python3 "$D/verify.py" >work/072-replay.log
cmp "$D/offline.log" work/072-replay.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

The verifier checks actual PC-relative FDE starts, spans and CIE backlinks
against the index, decoded branch boundaries, selected contiguous operand
sequences, direct targets and ELF RELATIVE slots. The collector comparison
uses the existing eight four-byte relocation fields per body. Raw differences
are 29 and 27, zero outside those fields. Caller comparisons use the first
target peer as reference, with no normalization. All differences must lie
in direct call or RIP displacements or the four checked list fields.
Two in-memory input corruptions change the step and descriptor after digest
validation. The third control substitutes another genuine consumer.
Each must fail for its specified reason. No target execution.

The previous packet verifier passed both FDEs and six controls. make doctor
passed. make verify verified 39 imports and pinned repositories then failed
in verify_packets on ../../../src/exchange/src/perp_trade_limits.rs, unchanged
from HEAD. An earlier timed-out run was retried on
ad6844e07f14ab6dfd197ca8284240c0fc5a440e and reported a digest mismatch
for src/evm-rpc/src/handlers.rs before Boat advanced the base.
Repository-wide validation remains open. Integration handles PR counts and CI.
