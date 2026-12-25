# RE-001 #3925 | Vault digest state transfer and cleanup on #115

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base 9db3ecb8aeb997a60d0e196669550811521923cf.
Can the state copy and the ownership of the serialized input across the
two permutation consumers be identified independently?

## Scope and prior evidence

The child manifest in src/node115-vault-address/permutation-adapter
points directly to ../../node115-sponge-permutation/lib.rs. The parent
src/keccak.rs calls permutation::permute in permute_bytes for both
update and finalize. This source adapter supplies the numeric permutation.
The native wrapper uses separate tiny-keccak functions. RE-009-sponge-permutation-115
covers the permutation, RE-005-node115-vault-address-derivation identifies
the creator/request pair and its digest and excludes unwind, and
RE-002-node115-deps-wave-cleanups already covers the 49-byte drop helper.
The new work binds the state move and two cleanup levels in that caller.
Only this README, verify.py, offline.log and MANIFEST.sha256 are added.
No Rust compilation, new membership, registry edit or gate claim.

## Observations

* RE-010-i3914-l1-shared-relocations-wave1 supplies the hash-checked
  placed.bin slice for node115-i3914-utils-rmp-keccak-38d2ef0. Its
  comparison.json leaves PLT32 at +61 and GOTPCREL at +264. Seven bytes
  differ. The disjoint wrapper at 0x38d2ce0 passes the same stack addresses
  and size to the unique memcpy GLOB_DAT slot. The JUMP_SLOT is excluded.
  G + A - P = 0x64df508 - 4 - 0x38d2ff8 predicts 0cc5c002 little endian.
  This accounts for four bytes, giving 514/517 explained. Raw equality
  stays 510/517. No masks or code writes. The three differing bytes at
  +61..63 belong to the serializer call, still unplaced independently.
* At 0x38d2f4c the wrapper loads R14/R15 from stack +0x20/+0x28
  before clearing those slots for state. Update receives R15 and the
  length from +0x30. The 224-byte copy moves state from +0x20 to +0x108
  before finalize takes that second address and a 32-byte output at RSP.
  Both callees have permutation calls through 0x64ecb70. Their CFI at
  the selected calls saves R14/R15 at CFA-32/-24. Neither has an LSDA.
* The wrapper LSDA assigns update and finalize to 0x38d30d7 and
  memcpy to no landing pad. Serializer cleanup at 0x38d30c3 reloads
  stack fields. Digest cleanup instead tests R14 and conditionally calls
  slot 0x64df4a0 with R15, R14, zero before _Unwind_Resume.
* The enclosing digest call at 0x46dbaf6 has a separate cleanup
  at 0x46dbb8a passing the same pair base RSP+0x10 to 0x46eebb0.
  Its two independently guarded releases use +0x28/+0x30 then
  +0x40/+0x48 relative to that base, exactly the outer stores at
  +0x38/+0x40 and +0x50/+0x58. The second release is a tail jump.
  The outer landing pad then resumes. See offline.log for call-site
  ranges, actions, operands, FDEs and the corrupt-table result.

## Inference and limits

The saved registers preserve capacity and pointer of the serialized
vector after stack reuse. If unwinding propagates through these frames,
the inner cleanup releases that buffer first, then the outer pair
drops the cloned name and description in order, skipping empty allocations.
Names follow RE-005. This establishes static cleanup routing only.
It does not establish that the permutation throws or a panic is reachable.
Full FDE decode and local direct jump checks do not prove all path
feasibility, indirect edges, personality behavior or whole-node identity.
The next independent placement needed is the pair serializer 0x41d4c70.

## Evidence

Run from repository root with the existing #115 index and versions in
offline.log. The verifier checks actual .eh_frame entries, dynamic
relocations, selected CFI rules, ULEB call-site tables and Capstone x86-64
operands. It substitutes the valid serializer landing offset into a
private copy of the update table entry and requires a specific rejection.

```sh
p=research/work-items/RE-001-node115-nested-vaults-024-proof
python3 "$p/verify.py" >work/024-replay.log
cmp "$p/offline.log" work/024-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

On the clean base, make doctor passed. make verify authenticated the node
then failed in tools/verify_packets.py with "Packet file digest mismatch:
../../../src/exchange/src/perp_trade_limits.rs". Same failure on initial
7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db. The packet checks are isolated.
No target execution, network or full-suite run.
