# RE-004 #3920 Asset indices on HIP-3 creation

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `5e1afe2f317a1f9897a21c2d120e9c26db744618`.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) contains the authenticated input,
source hashes, tool versions, selected ELF VA instructions, unwind ranges,
relocations and raw test excerpts. From repository root with cached dependencies run
`bash research/work-items/RE-010-node115-dex-disable-precedence/creation-asset-index/replay.sh`.
Only independent Rust runs. The replay archives the reference into ignored
work/ and changes only temporary copies for negative controls.

Proof of change: The previous constructor callback had to invent the initial
indices. Clearinghouse::for_creation in src/dex-registry/src/registry/oracle.rs
now supplies the asset state for that callback after creation admission.
This changes which names and custom keys a new DEX can register.

## Static observations

* In 0x4469de0 the argument byte +0x4d goes to stack +7. At 0x446a54b
  RCX becomes 0x8000000000000001. RAX starts at zero and takes RCX if
  bit 0 is clear. The store at 0x446a673 is +0xe0 from the R9 argument
  at stack +0x140. Slot 0x64eaaa0 calls 0x447edf0. On the present schema
  branch, R15 points at R9+0xe0. The loads at 0x447f447 reach stack +0x380
  and then output +0x408. The empty map at +0x428 follows in the same copy.
* The present branch loads (0,8) from 0x451d40 for +0x378. The tree root
  and count at +0x4c8 and +0x4d8 start at zero. The empty vector at stack
  +0xf0 after 0x447f048 is copied to +0x148. See the
  [oracle insertions](../oracle-append/README.md). At 0x447da1c only the
  +0x408 sentinel skips the Main lookup through 0x64e69b8. At 0x446c17d
  a successful lookup and both present fields enable the +0x428 insertion.
* The equal vector count at 0x446a3fc passes through RDX, R15 and RSI
  into 0x3c43300 via 0x64e9660. It becomes metadata +0x50 alongside the
  empty records from R8 and custom tables from R9. The latter come from
  slot 0x64e9658. The [seed](../../RE-007-node115-margin-table-snapshot-load/README.md)
  inserts key 50 at 0x3c41d08 into an initially empty tree. The single
  collected row falls under the 64-row flat limit at 0x3c41e87.
  At 0x447f48c the constructor copies this metadata to the output head.
  The existing ID calculation at 0x3c422f9 multiplies that PDI by 10000
  and adds the prior record count. Admitted PDI 1..1999 and first offset
  zero stay within u64.

## Comparison and limits

Test results: Base E0599 with the two new registration_pair.rs tests.
Cargo and rustc 1.97.1, locked offline debug and release each passed
38 tests and two doctests. All 256 flag bytes exercise two staged errors,
one creation and one live append each. Main has key 51 and names B,A.
A missing C with key 51 distinguishes suffix failure from table rejection.
Key 50 then admits C with mapping off or A with mapping on. Built-in
49 admits B. The tests check IDs 10000 and 10001, optional reverse
mapping to 1 and 0, and an empty PDI 1999 constructor. Whole-byte
truthiness, seed 51 and fixed PDI 1 each fail the controls.

These are branch-derived synthetic cases. High flag bits probe the mask
without claiming wire reachability. The flat store and tracked set are
logical projections assuming successful helper calls. Table values are
opaque unit payloads. Limits, other pair state and decimal parsing still
come from the caller. No compiled comparison, normalization, whole-layout
or gate claim. Next trace the collateral-dependent value placed under key 50.
