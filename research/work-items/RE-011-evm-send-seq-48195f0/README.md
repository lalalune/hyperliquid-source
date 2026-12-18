# RE-011 #3918 · SendToEvmData from a sequence of bytes

EVM, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 928338888f. Static, partial identity evidence. No gate change.

## Evidence

The direct call at ELF VA 0x492b55d in the FDE starting at 0x492a500
enters 0x48195f0..0x4819943. The 851-byte reader has FDE 0xf079c4,
63 matching CFI bytes and no LSDA. Its length error uses the five-field
name at 0x9105f9 via 0x64999f8. At 0x4819648 it calls the fixed-byte
visitor, at 0x48196e4 the destination chain visitor, and at 0x4819744
it widens a byte for the gas limit. The nonce path beginning at
0x48197aa instead constructs an unsigned Unexpected and passes the
invalid-type format to 0x4892290 at 0x481981d. The data visitor is
called at 0x481988b. The nonce and destination paths use different
Expected tables and messages, even though both process an unsigned
byte. This is the Serde byte-sequence specialization only.

| Table | Callback | Expected text |
|---|---|---|
| 0x649aa38 | 0x4d9c2f0 | tuple struct Nonce |
| 0x64b5230 | 0x59420d0 | tuple struct DestinationChainId |

## Implementation and comparison

This closes the second reader left open by RE-011-node115-evm-seq-visitors.
The existing RE-011-evm-context-seq-2fae280 profile with derived Nonce
produced 736 bytes, including an out-of-line nonce call. The independent
newtype visitor in nonce.rs preserves the default unsigned rejection and
requests inlining for visit_u8. The hints and surrounding monomorphizations
are build hypotheses. Two clean builds of the locked RE-011-alt-evm-decoders
harness with that change yield the same full post-ThinLTO function.
bodies.bin contains its untouched bytes. census.json records every raw
difference and all 21 four-byte PC32, PLT32 and GOTPCREL fields with addend
-4. **772/851 raw and 767/767 outside those fields** agree. No other
reader or helper receives credit.

The verifier checks the symbol-to-destination mapping, three vtables,
string descriptors, encoded format, vendored value.rs Location, GOT
targets and nine helper bodies outside their own relocation fields.
The chain helper uses the same format, Unexpected, Expected formatting
and error destinations as the inline nonce path. Transitive helper
bindings, CIE, final placements, other input forms and the whole EVM
denominator remain open. Next compare the inlined default contexts
in the HyperEvm reader at 0x2fc0e20.

## Reproduce

From repository root with Linux x86-64, Rust 1.95.0, cached dependencies
and pyelftools. Only independent Rust is compiled. See offline.log for
versions, hashes and controls. The first capture used census.py --write.

```sh
p=research/work-items/RE-011-evm-send-seq-48195f0
out=$(mktemp -d work/send-seq.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass/target/release/deps"
    python3 -B "$p/negative.py" "$out/$pass/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The comparisons reject truncation, a shifted start, opcode corruption
and omission of any individual mask. negative.py rejects 44 in-memory
mutations covering both boundaries, the caller, FDE range, displacements,
data and helper entries. Registration used `python3 -B "$p/register.py"`
and `make catalogue` after staging.
