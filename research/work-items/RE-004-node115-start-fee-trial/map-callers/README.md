# RE-004 #3913 · Fee trial map calls in both state layouts

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `182798e7465d540736ff1f8a537a903de3e64e24`. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: wide-caller used hash_key, find_index and master stand-ins.
callers.rs adapts the MIT RE-010-node115-fee-trial-sub-account/fee_trial.rs
layout and response model. Both variants now use the same concrete IndexMap
types from child-lookup and reverse-membership. The library contains an
unresolved Rust declaration for the final transition. Only object files
are inspected. The opaque action and tracker types are ABI probes and
cannot be used to invoke that transition.

Test results: two clean builds agree. In offline.log each row gives VA,
raw equal bytes, full FDE size and excess DW_CFA_nop bytes. All five
bodies match after placement. Raw 1467/1577, outside 112 relocation
bytes 1465/1465, placed 1577/1577 without masks. The two wrapper CFI
programs each have four extra trailing zeroes. CIE, effective CFI and
LSDA presence agree. All 1577 single-byte low-bit changes failed equality.
Swapping the layouts changes the unrelocated caller text.

Runtime logs: offline.log records both builds, generated Rust digest,
object and target bytes, every relocation (four bytes with addend -4),
file records and CFI. The comparison requires the actual PLT32 symbols
at +105, +121 and +232 to resolve to the same emitted definitions
for both wrappers. At +281 the GOTPCREL operand selects 0x64e50b8
whose RELATIVE addend is 0x3c18390. The compiled get shares the same
hash definition and calls the compared hashbrown search. The two table
searches share four file records. Paths are compared over the declared
length, excluding the object's trailing NUL. Panic slots are resolved
by child-lookup's plan.

## Observations and limits

0x5133510 and 0x51336a0 compare mode against three before testing
membership. A mode hit selects 0x91. The reverse hit writes 0xea at
output +16. On a miss the forward map at state +0x47c8 or +0x3c58
supplies the optional vector reference in r9. The reverse map starts
72 bytes later. The user and vector types model observed layouts only.
The 0x4716880, 0x3ee6c20 and 0x3ed25b0 bodies are now compared in
the caller build itself. The shared hash at 0x4717440 still measures
355 versus 363 bytes here. Its placed address is conditional on the
separate child-writer result. Next recover the writer split in this
build. Panic implementations, final transition, runtime behavior and
whole-ELF identity remain open. Existing windows only, no registration
or gate change.

## Reproduce from the repository root

Python 3.12, rustc 1.95.0 (59807616e), locked offline child-lookup
dependencies, release opt-level 3, overflow checks, 16 codegen units.
replay.py retains the vendor remaps and emits a library in temporary
work directories. No captured execution.

~~~sh
p=research/work-items/RE-004-node115-start-fee-trial/map-callers
mkdir -p work
python3 -B "$p/replay.py" >work/map-callers.log
cmp work/map-callers.log "$p/offline.log"
rustfmt +1.95.0 --check "$p/callers.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
