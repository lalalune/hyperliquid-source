# RE-011 #3918 | RPC transaction construction at 0x16ef450

HyperEVM projection, dependency vendored-crates. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 591b08e54d with the comparison helpers from RE-011-evm-node-drops-23046c0.
Partial static result. No gate requested.

## Evidence

All addresses are unrebased ELF VAs with exclusive ends. The system
transaction loop calls this constructor at 0x232e5e3 inside 0x232dff0.
The other direct calls are at 0x17201a5 and 0x1720bf7. census.json records
the sites, enclosing FDEs and instruction bytes. The incoming scan decodes
E8/E9 candidates from FDE starts and excludes indirect calls.

The complete FDE [0x16ef450, 0x16ef624) agrees with the post-ThinLTO
function for alloy_rpc_types_eth::Transaction<TxEnvelope>::from_transaction.
The [earlier projection](../RE-002-node115-dep-vendored-crates-alloy-rpc-types-eth-proof/README.md)
recovered the fee arithmetic in 131 bytes. Here the typed constructor
also reproduces the dispatch, object construction and cleanup path.
The role names below are inferred from the licensed specialization.

* The compiler sizes are 432 for Recovered<TxEnvelope>, 136 for
  TransactionInfo and 560 for the result. At 0x16ef58e the object copies
  432 bytes from the first operand to output +0x50. The block hash option
  moves from metadata +0x61 to +0x200. Block number, index and timestamp
  move from +0x10, +0 and +0x30 to +0x20, +0x30 and +0x40.
* Base fee presence at +0x20 selects the cap table at 0x47d444 or,
  when absent, 0x47d430. The third table at 0x47d458 dispatches tip
  limits. Each has five signed offsets. The repeated slot selects two
  paths by comparing the low word of the tag against 2. The 15 compiler
  PC32 records resolve to the exact target instruction boundaries.
* Without a base fee the result is the cap. With a base above the cap
  it is the base. Otherwise it adds the smaller of the available room
  and priority limit to the base, using the full room for fixed prices.
  This sum fits u128. The retained carry branch goes to 0x16ef5fc.
  The Location at 0x640b6e0 matches line 194, column 17, and its
  relocated pointer selects the 80 matching filename bytes at 0x44f436.

## Comparison and limitations

Two independent clean builds produce identical function bytes. One
new dependency window, zero fully raw-equal. 434/468 raw bytes agree,
432/432 outside nine unplaced four-byte fields. The PC32 references
to the three tables have addends 16, -4 and 36 in instruction order.
The Location PC32, two PLT32 calls and three GOTPCREL fields use -4.
The three literal mismatches in the simple byte comparison are the
unlinked jump-table suffixes. The separate table check resolves every
entry from its own table base. The data and helper bodies get no credit.

The GOT identifies memcpy and two panic helpers. The PLT stub resolves
to the _Unwind_Resume import. The other direct call reaches 0x16f2520.
The compiler names a Recovered envelope with TxEip4844Variant there,
but its cleanup is 985 bytes against 989 in #115. That existing helper
registration is untouched. CFI and LSDA bytes agree after resolving
the CIE link, personality, PC and exception table pointers separately.
Runtime import implementations, helper identity, actual crate revision,
the caller reconstruction and the EVM denominator remain open. Next
check how 0x176d6c0 supplies the recovered envelope to the projection.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12, pyelftools 0.33,
Capstone 5.0.7. Run from the repository root. The harness reuses the
manifest and lockfile of RE-011-i3924-eth-rpc-json-writers, including
alloy-consensus and alloy-rpc-types-eth 2.1.1 (MIT OR Apache-2.0).
New probe and checks are MIT. census.py pins both inputs and records
the exact cargo rustc options. Release uses opt-level 3, overflow checks,
ThinLTO and one final codegen unit. The dependency source prefix is
remapped to the observed vendor directory for Location comparison.
No captured code or hash/signing operation runs.

```sh
D=research/work-items/RE-011-evm-rpc-transaction-16ef450
P=research/work-items/RE-002-node115-dep-vendored-crates-alloy-rpc-types-eth-proof
M=research/work-items/RE-011-i3924-eth-rpc-json-writers/crate/Cargo.toml
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$M"
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/constructor.log
cmp "$D/offline.log" work/constructor.log
python3 -B "$D/links.py"
python3 -B "$P/verify.py" >work/fee-boundaries.log
objdump -d -Mintel --start-address=0x16ef450 --stop-address=0x16ef624 artifacts/node/115/hl-node
```

The fetch is only needed for a cold cache. The older independent model
passes 768 synthetic fee cases. Its replay differs from the prior log
only in pyelftools version (0.33 here versus 0.32). offline.log records
the two builds and rejection of shifted table, changed opcode, length
and relocation mutations. Build replay permits bijective compiler symbol
renaming and changes in object CIE placement. Use --register only for
initial registration, then make catalogue.
