# RE-011-alt-wire-fields • #115 EVM and staking map keys

Which unregistered byte-key selectors belong to the EVM wire records
and validator L1 vote tracker, and can the HyperEvm selectors be linked?
Issues #3918 and #3928. Baseline b2315ad32, plus the RE-008-alt-staking-field-placement
ELF and operand checks. Linux x86-64 hl-node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are unrebased ELF VAs. Static analysis only.

## Evidence

Starting with unmatched FDEs that compare bytes at RSI and store tag 9
at RDI, I checked direct callers for relocated Serde descriptions and
reconstructed field order from the selector stored at RDI+1. For example
0x2f8e520 checks 12, 14 and 13-byte lengths. The 13-byte accounts_hash
case selects zero, contracts_hash one, storage_hash two and other keys
three. The caller at 0x3332c00 references “struct LtHashes with 3 elements”.
The component binding also agrees with src/evm/src/lt_hash.rs.

records.json has the 28 exact .eh_frame ranges, their unique observed
direct caller FDEs, and 68 decoded E8 sites including three second-level
caller relationships. The replay scans .text for candidate calls and uses
objdump from each owner start to verify instruction boundaries. It checks
the caller's RIP-relative reference to a relocated pointer and length
against the exact expected record name and arity. Indirect call coverage
is unknown.

| Record | Copies | Bytes per copy |
| --- | ---: | ---: |
| EvmContract | 3 | 239 |
| LtHash | 1 | 175 |
| LtHashes | 1 | 355 |
| SendToEvmData | 3 | 579 |
| L1ToEvmErc20Transfer | 3 | 483 |
| TxLegacyWire | 2 | 411 |
| TxEip2930Wire | 2 | 521 |
| BlockBodyWire | 2 | 255 |
| TransactionSignedWire | 2 | 153 |
| SignedAuthorizationWire | 3 | 286 |
| BuildBlockContext | 3 | 261 |
| ValidatorL1VoteTracker | 3 | 268 |

The three BuildBlockContext decoders are called by HyperEvm decoders.
For example 0x33b8530 calls 0x315de10 which calls 0x2fbb210.
This supports EVM ownership here despite the consensus allocation of
the separately registered same-name diagnostic. ValidatorL1VoteTracker
follows the staking allocation of its existing visitor. These are
attributions based on callers and keys, without original module symbols.

## Implementation and comparison

src/node115-alt-chain-fields implements the 12 private selectors. Its
u32 prefix wrapper and nine-variant error layout follow the local MIT
staking field visitor model. Only the private select methods receive
comparison credit. The model captures the success discriminant and
output convention. Error payload types and the wrapper's short-buffer
behavior remain outside the binary claim. Both transaction families
accept gas and gasLimit for index 3. Changing the alias to gasLimiT
fails all four comparisons even with PC32 fields masked.

The replay also compiles the original Stream F lib.rs for eight wave
4 HyperEvm selectors. Both inputs produce identical objects on a second
build. Each function has the exact STT_FUNC and FDE length. For 21
switches, each candidate base plus every signed table word must equal
the corresponding compiler arm VA. All 21 complete tables are unique.
60 SIMD operands use the first aligned occurrence of the compiler's
16-byte constant. The latter is a layout hypothesis. For both, apply
the selected VA minus the VA after the four-byte field. linked.bin
contains compiler output after placement. Every field shift by +8 and
each final-byte mutation fails comparison. No masks remain.

* 25 new EVM windows add 8,754 bytes and three staking windows add 804.
* Eight existing EVM windows (8,689 bytes) gain 271 raw-equal bytes.
  Original candidates remain in the registry. All 36 are raw-equal.

No state transition, transaction validation, component gate or full
decoder equivalence is claimed. Next follow the EIP-2930 accessList
selection through its value decoder and duplicate-key path.

## Offline replay

Python 3.12.3, GNU objdump 2.42, rustc 1.95.0 (59807616e), Linux x86-64.
The replay uses edition 2021 rlib objects with opt-level 3, overflow
checks on and one codegen unit. The commands below run from the root.
The write pass regenerates byte registration. Omit it for read-only
verification. See offline.log for the observed results.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR=$PWD/work/target-consensus-evm-alt
p=research/work-items/RE-011-alt-wire-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-alt-chain-fields/Cargo.toml
python3 -m unittest -v tests/test_alt_wire_fields_115.py
python3 "$p/replay.py" --write
```
