# RE-001 #3925 | #115 subaccount creation and reverse lookup

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on b7afab26968638c5f50e58fd5f8796fe725a398a plus the assigned changes
identified by the file hashes in offline.log.

## Observations

The prior admission API required both a derived address and a collision flag.
The caller FDE [0x366a620,0x366ac91) bypasses derivation on low R8 and on
a full vector (lookup 0x4716880, count at +16). Its indirect call at
0x366a6e6 resolves via 0x64e6a40 to [0x366aca0,0x366af57). That callee
also calls 0x4716880, reads +16 or zeroes r12d on a miss and stores
0x1a2 on normal return. The caller tests that tag. With count one at
tracker+0x58, the caller loads the pointer at +0x50 and compares 16+4
bytes at entry+8 and +24. A full mask branches to 0x366a79e and writes
0xe7 and the 20 bytes before the name length check. The verifier checks
both ELF unwind extents and direct jump boundaries. See offline.log for
selected instructions, relocation, input hashes and mutation result.

## Interpretation and limits

SubAccountTracker::admit_new_sub_account in src/vaults/src/sub_account.rs
uses the supplied master's rows for capacity and derivation, then the
global reverse index for collisions, including a key owned by another
master. The existing derivation uses node115-vault-address. Supply valid
(year, ordinal, seconds, nanos) and consistent state. No insertion occurs.

tools/x86_115.py interprets caller instructions offline. Master lookup
returns synthetic rows or null. The derivation hook checks arguments and
supplies successful results from rows 0,1,2,4,5 of sub_account_derive_address_115.tsv
(RE-001-node115-vaults-behavior-subaccount). Rust derives independently.
Fixtures isolate the two maps, including synthetic counts with an empty
reverse index. The static flag at 0x64f01d8 is zero and name capacity is
zero. Each new TSV row holds derivation index, volume, reverse key or dash,
and tag or label-stage entry. The interpreter stops at 0x366a889 on misses.
Valid and empty label outcomes beyond that point are Rust regression checks.
Only empty and singleton reverse paths are compared. Multi-entry hashing,
exceptional derivation, append, allocation, unwind and full result layout
remain outside this comparison. No compiler identity, registerable byte
window or gate change claimed.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. All 69 crate
tests passed with the change. See checks.log for selected raw output.
Replay from repository root with Python assertions enabled.

```sh
p=research/work-items/RE-001-node115-part-vaults-06-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/v06-replay.log
diff -u "$p/offline.log" work/v06-replay.log
CARGO_TARGET_DIR="$PWD/work/v06/target" cargo +1.95.0 test -j2 --offline --locked --manifest-path src/vaults/Cargo.toml
```

Proof of change: 440 outcomes across four volume boundaries and 22 key
cases per derivation row (absent, exact and high-bit flips in each byte).
110 low volume, 44 full, 13 duplicate and 273 label-stage outcomes.
Changing the interpreted displacement at 0x366a86b from 0x18 to 0x19
loses an exact hit. The artifact is never modified or executed.

### Replay after integration

The [original trace](before-integration.log) precedes the separate
`modify_sub_account` update. The [integrated trace](offline.log) on top of
`73554a0fc5dfef8d45202e6e06b6f009c626c443` reproduces the same
admission paths and checks. Only the source file checksum changed.
