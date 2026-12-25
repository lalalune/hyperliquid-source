# RE-005 #3912 · RawMarginTable in perpDeploy.insertMarginTable

Component action-wire, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 11c51c1923. Which buffers feed the two tier sequence helpers,
and do the named and owned MessagePack paths share the table writer?

## Evidence

All addresses are ELF VAs. The checker follows the direct calls in
these FDEs, verifies the tag, variant and field strings and keeps the
caller blocks in census.json. Mode names follow the existing
[sequence](../RE-005-i3912-margin-tier-sequence/README.md) and
[MessagePack](../RE-005-i3912-vote-tier-rmp/README.md) studies.

| Path | perpDeploy call | Payload | insertMarginTable | marginTable call | Field writer | Table call |
|---|---|---|---|---|---|---|
| Named MessagePack | 0x36b3e89 | 0x36a77e0 | 0x36a7b6e | 0x36a7c38 | 0x467a890 | 0x467a8b2 |
| Owned MessagePack | 0x36b6809 | 0x36a9460 | 0x36a97ee | 0x36a98b8 | 0x467a890 | 0x467a8b2 |
| Pretty JSON | 0x36b1486 | 0x36a8550 | 0x36a88d2 | 0x36a896e | 0x467dcf0 | 0x467dd0d |

Variant 4 has two fields. Both MessagePack sites pass the payload
pointer advanced by 32 in r8. The field writer forwards it in rsi.
A full .text scan for E8 rel32 operands to the two table starts finds
only the last column's two distinct sites. Indirect reachability
remains open. Count the shared MessagePack extent once.

Both table writers preserve rsi in r15, allocate 160 bytes for two
80-byte pairs and reference RawMarginTable at 0x7db2f7. Each sends
UnvalidatedCollection (21 bytes at 0x7d39d4) with rcx equal to r15
to 0x45a2dd0. The second call uses the same name and r15 advanced by
24, targeting 0x45a25c0 or 0x459f900. Each call tests tag 28 on
return. Success allocates a 64-byte box, sets tag 19 and uses
UnvalidatedString or UnvalidatedVec. Field keys are description
(0x7da3bd) and marginTiers (0x7db305), both length 11. Final success
writes tag 26. The error path writes 28 and drops initialized fields
before a tail jump via 0x64df4a0. The byte checks include both input
offsets, error comparisons, allocations, output tags and cleanup edges.

## Implementation and comparison

driver.rs independently models the table as a derived struct with
camelCase keys and nested newtypes. The VoteGlobal probe enum supplies
extra monomorphizations for code generation only. It makes no claim
about an extra wire variant. The type of MaxLeverage and exact tier
validation rules are outside this comparison. The scratch serde copy
uses the prior sequence harness's outlining choices. For the measured
build, inline serialize_field and extend its fields with one pair.
The control retains push and the original inlining policy for that
method. It emits two grow_one calls per writer and fails both length
checks. These choices establish one possible compilation profile.

| Body and extent | FDE | LSDA | Raw equal | Outside RELA | Push control |
|---|---|---|---|---|---|
| MessagePack [0x469c820,0x469cc93) | 0x12ba380 | 0x346a50 | 1032/1139 | 1027/1027 | 1281 |
| JSON [0x469cca0,0x469d0b3) | 0x12ba3e4 | 0x346a9c | 934/1043 | 931/931 | 1217 |

Two fresh builds give identical bodies.bin and census.json. Each
object and linked body qualifies excluding only 28 four-byte RELA
operands (PC32, PLT32 or GOTPCREL, addend -4). The checker resolves
literals, direct calls, GOT slots and the unwind PLT entry on both
sides. It flips one bit at every offset, checks displacement changes
within masks and rejects truncated and extended bodies. CIE and FDE
bytes agree except the personality displacement, CIE distance, start
and LSDA displacement. Both 73-byte LSDAs agree in full. No virtual
dispatch observed. Neither body is raw equal.

In the derived profile, the String helper, personality, allocation
error, panic and drops at
0x3d90d10 and 0x46ef1c0 agree outside their object relocations.
At 0x46ecd10 all 30 residual differences are in 15 calls to 0x3d90d10
where the build calls itself. No mask added. Extents differ for malloc
(194/178), sdallocx (165/152), MessagePack tiers (1704/1594) and JSON
tiers (1316/1587), node/build. The joint builds address that tier mismatch. An explicit buffer
method extends the two table fields while leaving ordinary push
available to the nested tier serializer. A consuming caller lets the
compiler elide a redundant return of the result pointer. Each build
produces the same table object bytes as the corresponding derived
profile. The actual linked calls now reach matching String (241 bytes)
and tier helpers (1704 and 1316 bytes respectively) outside their own
relocations. Both table unwind checks still pass. The joint MessagePack
build also uses the earlier tier flags -Zmutable-noalias=no and
-Cno-vectorize-slp, with RUSTC_BOOTSTRAP scoped to the driver crate.
This changes the two Content drop lengths to 1101 and the 192-byte
drop to 176. The JSON joint build retains the cross-copy differences.

No additional helper credit, whole-link identity, runtime output,
original source identity or gate change claimed. Can the two drop
copies be distinguished in a single compilation without losing
the matching tier callee?

## Reproduce

Linux x86-64 repository root, Python 3.12.3, pyelftools 0.33, binutils
2.42, Rust and Cargo 1.95.0. Use fresh directories and cached locked
dependencies. build.sh uses the RE-010 rmp0814 lock (SHA-256
`f17b5f422a7f375a1df4103ab8d36f2288fc09847639c4483c27530ae64caa4a`),
serde 1.0.229, opt-level 3, checked overflow, ThinLTO, one driver
codegen unit and v0 mangling. No captured or rebuilt executable runs.

```sh
d=research/work-items/RE-005-i3912-raw-margin-table
unset CARGO_TARGET_DIR
bash "$d/build.sh" work/l84/me
bash "$d/build.sh" work/l84/mf
python3 -B "$d/census.py" --builds work/l84/me work/l84/mf
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording added --write to the paired check and redirected
stdout to offline.log. Initial registration uses
`python3 -B "$d/register.py"` and `make catalogue`.
