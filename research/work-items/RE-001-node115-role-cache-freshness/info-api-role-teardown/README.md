# RE-012 #3921 Info API role-cache destruction on initializer unwind

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api, base b3fb162cfff06790d2083317418c6d84f856a438.

## Reproduce

Run from the root with cached crates, Python 3.12.3, binutils 2.42 and
Rust 1.95.0. No captured or comparison executable runs.

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-teardown
bash "$d/build.sh" work/role-remap1
bash "$d/build.sh" work/role-remap2
python3 "$d/compare.py" work/role-remap1 work/role-remap2
```

## Evidence

ELF VAs. The sibling capacity packet identifies two calls with the
info_handler_user_role_cache label. Replay checks both E8 edges to
0x25055d0 and the edge from 0x2505b34 to 0x24ae7b0. The latter receives
the staged lock word at rsp+0xc0 with the 64-byte cache at +8. Its first
call at 0x24ae7bf passes +8 to the registered 0x24e7690 LRU destructor.
Normal return handles the remaining 16-byte bucket allocation. Its
exception path passes table and allocator addresses and two 16s to
0x2a349b0, then resumes at 0x63f0a50. The PLT jump reaches the
_Unwind_Resume JUMP_SLOT at 0x64ee178. This resolves the '?' in
RE-002-node115-harness-rematch-06 for this use of that shared body.

## Implementation and comparison

The Wave 21 hb16 locked ThinLTO harness supplies the manifests, binary
entry and extra map operation. drop.rs uses the sibling role-put types.
Mutex models only the cache offset during destruction. An unbounded
constructor keeps capacity setup outside this probe. No claim about
synchronization, unique source types or production compiler flags.
An exploratory direct drop pointer with a plain word prefix yielded
a 438-byte inlined destructor. No aligned credit for that layout.

offline.log retains FDE rows, object and target bytes and all nine
relocations. PC-relative placement uses S - 4 - P. GOT slots follow
unique RELATIVE entries for the registered helper VAs. Direct calls
use the registered LRU and hashbrown drops and verified PLT stub.
For both panic records the compiler path prefix is remapped to the
target vendor prefix. The line and column select known copies, then
all 24 file bytes and the pointer relocation to the 70-byte terminated
filename are checked. Duplicate records elsewhere preclude unique
placement inference. No masks or replacement of compiler bytes.

## Results and limitations

Before, the catalogue identified 8/9 references and no concrete use.
Both builds reproduce the prior raw digest, 134/168 raw and 168/168
placed with all nine references accounted for. Each rejects nine
shifted destinations and byte mutations throughout code and data.
Controller candidate for existing rust-core attribution only, no extra
text credit. Check overlap before registering the 32-byte raw LSDA
at 0x2208ac, two locations at 0x64459c8 and 0x6445980 and filename at
0x449d98. No FDE byte, transitive helper, whole-ELF or gate claim.
Base make verify failed on the exchange perp_trade_limits.rs digest
and catalogue-check reported stale components.json. Next determine
which wrapper calls unwind into this cleanup and which drops precede it.
