# RE-001 #3906 · Fixed-width MessagePack map keys

Foundation / vendored-crates, Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Reference c4898211e5. Which key names share a decoder,
and does a 20-byte address follow the same helper path as a 32-byte key?

## Evidence

ELF VAs. Each decoded map call loads its newtype name into rdx and
passes the corresponding length in ecx. Each callee checks length 10
before testing the special extension name. All five observed lengths
take the ordinary path. The byte counts in the three readers
agree with the primitive-types width in the probe.

| Map | Call | Name VA | Name | Decoder | Width |
|---|---|---|---|---|---:|
| 0x3752630 | 0x3752726 | 0x7d22b4 | BridgeValidator | 0x2f52fa0 | 32 |
| 0x3756bd0 | 0x3756cec | 0x7c66f7 | L1Hash | 0x2f52fa0 | 32 |
| 0x3764c00 | 0x3764ce2 | 0x459370 | L1TxHash | 0x2f52fa0 | 32 |
| 0x373f550 | 0x373f6a5 | 0x7c86b3 | OutcomeDeployer | 0x2f59670 | 20 |
| 0x375ffd0 | 0x37600c3 | 0x7c80a4 | Address | 0x2f6a7d0 | 20 |

The [proposal key probe](../RE-008-staking-proposal-key) recorded
0x2f52fa0 as a control. Here three separate Rust instantiations in
the new map probe independently reproduce that one FDE, its helper
bindings and all 18 jump table offsets at 0x649b9c. Count the target
once. Its unplaced body hash also occurs at 0x17c73a0 with different
bindings. No new distinct compiler body is claimed for that width.
The direct 20-byte reader references a separate table at 0x64ec70.
The nested key uses 0x64afa8. The names come from callers.
These comparisons constrain representation but do not recover type aliases.

The [deployer pair](../RE-001-node115-deployer-pair) suggests a User
wrapper around Address. OutcomeDeployer over User over H160 gives
989 bytes. ShortDeployer retains this shorter shape as a control.
OutcomeDeployer over User over Address over H160 gives 1008 and
references the signed visitor at 0x41e08c0. Its 114 bytes qualify.
Vtable 0x6483518 and the 25-byte method at 0x4229310 agree outside
their fields and resolve to tuple struct Address at 0x4658cd.
The name of the middle layer remains an inference. The earlier
packet registered only the lower instance. The present builds
instantiate the nested OutcomeDeployer key from the map context
and use the middle instance's own dispatch and vtable destinations.

## Implementation and comparison

The MIT probe derives Deserialize on named primitive-types 0.12.2
wrappers. BTreeMap with unit values retains deserializers for compilation
only. The map implementation and value types are outside this claim.
The earlier locked probe supplies the offline archives and helper checks.
Replaying its original verify.py here matched bodies.bin but failed
the final census.json equality check. The scratch regeneration differed
only on symbol and call_symbol lines including crate hashes. No prior
evidence changed. This packet compares both new builds and saves its
own symbols. Census reproduction requires identical compiler and dependency
identities.

| FDE, half-open | Raw | Outside fields | After applying observed bindings |
|---|---:|---:|---:|
| [0x2f52fa0,0x2f532ef) | 828/847 | 827/827 | 847/847 |
| [0x2f59670,0x2f59a60) | 985/1008 | 984/984 | 1008/1008 |
| [0x2f6a7d0,0x2f6ab05) | 802/821 | 801/801 | 821/821 |

Only the Address reader at 0x2f6a7d0 adds a window. On 4256faeeea
the [proposal key](../RE-008-staking-proposal-key) already supplies
the unplaced H256 object bytes for node115-dcopy-2f52fa0. The
[deployer edges packet](../RE-010-dex-deployer-edges) already places
0x2f59670. Both comparisons run against the earlier byte pools and
remain in prior_controls with no new credit. bodies.bin contains only
the 821-byte unplaced Address reader.

The three complete post-ThinLTO STT_FUNCs have two PLT32 fields
each and three, four and three PC32 fields respectively, all width
four, addend -4. None is raw-identical. Placement
applies S+A-P to compiled bytes with target-derived destinations.
Each table entry must resolve to an instruction boundary and the full
table must match. Each EOF descriptor and string matches. All 24-byte
CIEs and CFI tails match, no FDE has an LSDA. Replay rejects
omitting any field, shifting any start by one or truncating the body.
Flipping the low bit of each placed byte fails exact equality. Only
fields pass masked comparison. The 442-byte extension helper 0x3fbbb50
places with all eight bindings. The growth slot, memcpy import, free slot,
Expected vtable and three nested body comparisons follow the prior verifier.
See offline.log and census.json for both builds, raw counts, hashes,
unwind bytes, labels and bindings.

## Reproduce

Linux x86-64, repository root, fresh directories. rustc and Cargo 1.95.0,
Python 3.12, pyelftools 0.33 and Capstone 5. The pinned risk-outcome-rmp
lock supplies rmp-serde 1.3.0, impl-serde 0.4.0, serde 1.0.229 and
tikv-jemallocator 0.6.0. Offline release, opt-level 3, overflow checks,
ThinLTO, 16 units and v0 mangling. Linking suppressed, no execution.

```bash
key=research/work-items/RE-008-staking-proposal-key
p=research/work-items/RE-001-node115-foundation-fixed-key-readers
for i in a b; do
  bash "$key/build.sh" key75$i
  bash "$p/build.sh" named75$i key75$i
done
python3 -B "$p/rebuild.py" work/named75{a,b} >work/checkkeys75.log
cmp "$p/offline.log" work/checkkeys75.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

The earlier comparison was python3 -B "$key/verify.py" work/key75{a,b}.
Initial capture uses rebuild.py --write, census.py --register and make catalogue.

## Remaining gaps

The ordinary helper 0x32e36c0 is 2077/2078, including a direct any_num
call versus GOT indirection. Next isolate the numeric helper
at 0x14b6e30 shared by the ordinary paths. No helper credit. Recursive bindings, data placement,
dynamic resolution, full ELF and identity remain open. No gate change.
