# RE-002 #11389: alloy-sol-types SolCall::abi_encode for an ERC-20 transfer call (node #115 0x432bb90)

One window, 403 B, relocation-qualified against a rustc 1.95.0 build; 363 B raw-equal, the other 40 B are relocation
fields (jemalloc allocate/deallocate GOT slots and handle_alloc_error).

## Observed
- 0x432bb90..0x432bd23 (complete FDE) allocates 68 bytes, writes the selector bytes a9 05 9c bb (transfer(address,uint256)),
  ABI-encodes a 20-byte address and a big-endian U256 through a 64-byte word buffer and a one-entry offset vector, and
  returns Vec { cap 0x44, ptr, len 0x44 }. Two direct callers: 0x434c830 and 0x4353e61.
- The harness body is byte-equal outside relocation fields in two fresh builds (offline.log).

## Inferred
- The node declares this call with alloy sol! (the generated transferCall type is in the node's own crate; the body is the
  alloy-sol-types 1.7.3 SolCall::abi_encode default method). The declaration in harness/src/main.rs is written from the
  selector and the encoded layout; the node's own declaration text, crate and the callers' purpose are not established.
- Tagged dependency vendored-crates:alloy-sol-types, component foundation; not first-party credit.

## Build devices (not claims about the node)
- Two callers of abi_encode (first, second) keep it out of line; codegen-units = 2 for the harness crate.

## Reproduce
    sh build.sh A; sh build.sh B
    python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
    python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
    python3 -B census.py            # checks bodies.bin and records.json against the target only
