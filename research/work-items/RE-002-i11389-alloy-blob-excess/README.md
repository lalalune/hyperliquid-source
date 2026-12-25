# RE-002 #11389: alloy-consensus BlockHeader::maybe_next_block_excess_blob_gas (node #115 0x432a680)

One window, 365 B, relocation-qualified against a rustc 1.95.0 build of unmodified published crates; 313 B raw-equal,
the other 52 B are relocation fields (call to fake_exponential, five panic locations and GOT slots).

## Observed
- 0x432a680..0x432a7ed (complete FDE) tests an Option<BlobParams> tag, loads a header pointer from self, checks the three
  Option<u64> fields excess_blob_gas, blob_gas_used, base_fee_per_gas, and panics through five locations in
  z_vendor/alloy-eips/src/eip7840.rs (lines 126, 138, 147, 149), which are the lines of
  BlobParams::next_block_excess_blob_gas_osaka in alloy-eips 2.1.1. It calls fake_exponential (0x430b930) out of line.
- It has one caller, a direct call at 0x433de6f.
- The harness body is byte-equal outside relocation fields in two fresh builds (offline.log).

## Inferred
- self is a one-pointer wrapper whose BlockHeader impl reads a borrowed alloy Header; the harness models it as
  struct R<'a>(&'a Header). The real wrapper type in the node is not established; only its layout (pointer at offset 0)
  is shown by the code.
- The code is upstream (alloy-consensus default trait method, alloy-eips inline helper): tagged dependency
  vendored-crates:alloy-consensus, component foundation, not first-party credit.

## Build devices (not claims about the node)
- maybe_next_block_excess_blob_gas is taken by address so it stays out of line under its own symbol.
- calc_blob_fee and fake_exponential get extra callers so fake_exponential stays out of line, as in #115.
- alloy-serde is locked to 2.6.1 and ruint to 1.20.0 (cached releases); ruint 1.21.1 gives the same body.

## Reproduce
    sh build.sh A; sh build.sh B
    python3 -B census.py --generate A/x86_64-unknown-linux-gnu/release/deps B/x86_64-unknown-linux-gnu/release/deps
    python3 -B census.py --rebuild B/x86_64-unknown-linux-gnu/release/deps
    python3 -B census.py            # checks bodies.bin and records.json against the target only
