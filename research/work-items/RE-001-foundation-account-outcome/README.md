# RE-001 #3906 · SubAccount and Outcome map readers

Foundation allocation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d5b0cb6e8f with the companion [user-sets](../RE-001-foundation-user-sets/)
build. Static analysis only. Does the lower ThinLTO import limit recover
the missing SubAccount cleanup and distinguish the Outcome map from Hip3?
The [allocation](../RE-001-node115-foundation-owner-evidence/functions.tsv)
lists both functions under foundation. SubAccount is a serde_json
dependency, the other function is the base L1Map visitor.

## Observations

ELF virtual addresses and exclusive ends. All row boundaries agree
between the frame header and FDE records. The caller sites are E8
instructions within their respective caller FDEs.

| Full FDE | Caller / call | Raw equal | Outside fields | Fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x1f70680–0x1f715f6 | 0x2678bc0 / 0x2678c8d | 3638/3958 | 3622/3622 | 84 | 192 |
| 0x27c3310–0x27c36d6 | 0x2d1ce30 / 0x2d1d05f | 881/966 | 878/878 | 22 | 80 |

The [vault reader packet](../RE-001-node115-l1-vault-json/) left
0x1f70680 open at 3956 bytes. At import limit 100 the same two-byte
shortfall occurs here. Limit 60 yields the whole body including four
references to 0x1d92710. The local 90-byte drop symbol matches that
target outside its fields. The caller loads SubAccount and a six-slot
table at 0x643b010 with pairs n/name, s/sub_account_user and m/master.
The description at 0x6420338 points to "struct SubAccount with 3 elements".
The Expected vtable at 0x6426b50 resolves at +24 to 0x2773af0,
which loads "struct SubAccount". Both Expected tables, the jump table,
missing and duplicate field formats and three panic Locations are checked.
The read.rs path suffix and column agree, with source line 597 versus
target line 570. Absolute build paths differ.

The second visitor calls the 715-byte enum reader at 0x2831490. Its two
calls to 0x1e22770 and 0x1dec800 lead to 0x2749410, which loads the
five-slot table at 0x643ae90. The [log](offline.log) includes the decoded
names and all pointer VAs. The MessagePack arm at 0x27b5d70 also loads
this table and OutcomeSubDeployerActionVariant, then calls the same
constructor 0x2dad0a0. The arm at 0x279a260 loads Hip3SubDeployerActionVariant
and calls 0x2da2f60, shared with 0x27c09e0. That JSON twin changes
the enum destination, growth slot and constructor. Two other same-layout
bodies at 0x3728550 and 0x372dcf0 also fail destination comparison.
The [deployer set packet](../RE-001-foundation-deployer-sets-3728550/)
landed in 8ffb02ec79 with the same compiled SHA-256 for the two higher
addresses. The local 0x27c3310 comparison is a control only. Its record
is kept separately, with no body added to the pool or registry.

## Interpretation and controls

The compiled record has a String and two User fields. The second model
is an Outcome variant to BTreeSet of User map. The variant names and
shared constructors support the types. Original crate boundaries and
nominal Rust identity remain unknown. The import limit is experimental.
At 100 the map visitor is 694 bytes. Both runs at 60 agree on the
selected objects. The [checker](census.py) records every raw difference,
compares only outside actual PC32, PLT32 and GOTPCREL fields with
addend -4, then checks each destination separately. Both CFI streams
and LSDA arrays agree. Rejects include 39,392 single-bit errors, shifts
by one, one-byte truncations and extensions, two redirected SubAccount
fields and three substitutions from the Hip3 twin. Two relocation-qualified
bodies and zero raw matches. Only the SubAccount reader is registered.
No caller, helper or duplicate credit.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0, LLVM 22.1.2
and GNU binutils. From the root use the locked offline state harness
and two fresh build directories, or reuse the two user-sets outputs.
No compiled program is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-account-outcome
for i in a b; do
    taskset -c 0-4 bash "$d/../RE-001-foundation-user-sets/build.sh" "work/user-sets-$i"
done
python3 -B "$d/census.py" work/user-sets-a work/user-sets-b >work/account-outcome.log
cmp work/account-outcome.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f70680 --stop-address=0x1f715f6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27c3310 --stop-address=0x27c36d6 artifacts/node/115/hl-node
```

Append --write to regenerate census.json and bodies.bin. Register on
the base with `python3 -B "$d/register.py"` and `make catalogue`.

## Gaps

The helper records give unit, source and target extents and comparison
status. Four direct destinations differ in size at limit 60. The JSON helper
0x1d75420 is 207 vs 102 bytes, the set reader 0x1e33050 is 1064 vs 1304,
the iterator 0x2447f90 is 671 vs 938 and the constructor 0x2dad0a0
is 675 vs 706. GOT-only dependencies, nested data, runtime behavior,
personality and whole-ELF placement remain open. No gate change.
At limit 100 the same set reader symbol gives 1203/1304 raw and
1196/1196 outside 27 fields with equal CFI and LSDA. The 938-byte
iterator from that build has 766 differences outside fields. The
helper comparison earns no credit. Next isolate which traversal
context selects the initial branch order in the iterator.
