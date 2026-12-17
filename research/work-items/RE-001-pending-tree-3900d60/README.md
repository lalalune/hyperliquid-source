# RE-001 #3914 · Pending address and deadline insertion at 0x3900d60

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 01dcb2d409. Can the complete ordered insertion below the
[l1-shared primary approval](../RE-001-agent-approve-3be8990/) be rebuilt?
Credit one rust-alloc dependency window across all callers.

## Reproduction

From repository root, Linux x86-64, Rust 1.95.0, GNU binutils 2.42,
Python 3.12.3 and pyelftools 0.33. All ELF analysis is static.

```sh
D=research/work-items/RE-001-pending-tree-3900d60
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3900d60 --stop-address=0x3900ee5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be7200 --stop-address=0x3be8dc1 artifacts/node/115/hl-node | grep 'call .*3900d60'
readelf -Wr "$tmp/first/release/agent_approve_probe"
```

build.sh stages the MIT [approval harness](../RE-010-node115-agent-approve-partial/probe/)
and [primary write](../RE-001-agent-approve-3be8990/approval.rs) under work/.
The found manifest from [pruning](../RE-010-node115-agent-prune-retain/probe/found/)
allows sibling insertions for the pending, primary and reverse maps.
Move MainAgent and the 20-byte Address with its hash and zero
constructor to found with those insertions. Add an address-only
set insertion caller in the binary. Use six binary codegen units, ThinLTO,
overflow checks, opt-level 3, --emit-relocs, indexmap 2.10.0, hashbrown
0.15.2 with inline-more and chrono 0.4.38. Both builds are locked and
offline. The probe's allocator stand-ins remain outside this comparison.
Use census.py --write to export the unmodified linked compiler body and
census.json. register.py runs register_census_delta and moves only its new row to dep-rust-alloc-02
on a base without this registration. Stage the packet before make catalogue.

## Observations

Calls at 0x3be7809, 0x3be7d58, 0x3be8195 and 0x3be8ce8 all resolve
to one .text FDE [0x3900d60,0x3900ee5). The comparable linked
BTreeMap::insert symbol and FDE both cover 389 bytes. The CIEs match.
FDE bytes match outside [4,12), the CIE pointer and initial PC.
Neither has an LSDA. census.json retains the raw frames and the two
child extents.

The search scans 32-byte keys with count at +0x16a and child pointers
at +0x170. At 0x3900ddd the comparison length is 20. The call through
r12 at 0x3900de5 follows the memcmp load from 0x64dfb50. Ties compare
a signed word at +20 and unsigned words at +24 and +28. An occupied
entry returns AL=1. The vacant path calls 0x370cdc0 at 0x3900ec5 and
returns AL=0. This agrees with the underlying map's presence result.
The set wrapper reports whether the key was newly inserted.

## Controls and limits

The primary approval build has a 2,658-byte child at the analogous call.
That caller match alone cannot establish this function. Two fresh builds
of this probe agree on linked .text, frames, symbols and relocation records.
381 bytes agree raw. All 381 bytes outside the two four-byte displacements
agree. Only +0x46 (GOTPCREL to memcmp) and +0x166 (PLT32 to
VacantEntry::insert_entry) are excluded, both with addend -4. The verifier
resolves both imports and checks the direct targets and 285-byte child
extents. Each of 389 single-byte flips fails either comparison or endpoint
validation. Shortening or extending by one byte also fails. See offline.log.

## Single linked build

The same ELF also reproduces the primary approval (989/989 outside 21
fields) and the [pending map insertion](../RE-010-node115-agent-set-insert-core/)
(1,035/1,035 outside 28 fields). The two direct call displacements at
approval offsets +0x359 and +0x3be must select these exact tree and map
symbols. Both links use the same tree drop for approval and map cleanup.
The 849-byte drop size agrees. checklink.py follows all static and GOT
edges, compares the eleven panic file suffixes, lines and columns,
checks CIE and FDE data with the approval verifier's pointer exclusions
and compares raw LSDA bytes. census.json includes all three comparisons.
Neither of the previously covered routines receives credit here.

In the earlier IndexMap 2.7.1 trial, core.rs lines 347 and 530 differed
from 344 and 527 in the node. Version 2.10.0 resolves both. Grow and rehash
remain different in extent (probe/target 43/100 and 1,954/1,953).
Matching lengths elsewhere do not prove the helpers equal. This probe
does not establish allocator behavior, absolute data paths, personality
identity, a unique type or the original Cargo graph. The tuple (Address,
NaiveDateTime) and pending role are inferred from callers and the probe.
No credit for the already registered child 0x370cdc0, memcmp, callers or
whole ELF. No vtable reference was observed in the tree insertion.
Component identity remains open.

## Immediate helper checks

The helper lines of offline.log give target VA, target and probe FDE
lengths, then the number of equal bytes outside compiler rel32 fields
when lengths agree. After excluding the two registered or proposed
insertion bodies and the memcmp and unwind imports, there are 19
distinct destinations. Fifteen match outside fields, including
261/261 bytes of the vacant child and 825/825 bytes of tree drop.
Besides grow and rehash, mismatched sizes occur at 0x15ed960
and 0x4717440. Without the two additional sibling callers for primary
and reverse insertion the corresponding helpers were two bytes short.
With them the exact calls to 0x3eca380 and 0x3eccdb0 yield 921/921
and 922/922 respectively outside fields. Each map has two same-size
symbols in this link. Resolve the approval call displacement and
relocation symbol to choose one copy, with no credit for the other. The nested checks retain both
hashes and the compiler offsets, types and addends for equal sizes.
The helpers' own outgoing bindings, data and unwind are unverified
here. These are diagnostics only, without additional registrations.

Registration replay on b0ae0cd2ac encountered 119 vendored-crates
entries in dep-rust-alloc-02. Applying shard_byte_windows to that shard
alone would partition it into multiple files and fail the single-shard
check. Keep register_census_delta for overlap, ID and digest checks.
Place only the emitted row in the existing shard and leave all prior
entries in place. No shared tooling changes.
