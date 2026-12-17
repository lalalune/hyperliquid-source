# RE-011 · #3918 · Signed transaction MessagePack Write envelope

EVM Slice B, bx_kg44v4m7_agent-2. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `656bc87d2`. This packet and fp-evm.json add the previously
unregistered caller of the five [transaction dispatchers](../RE-011-i3918-evm-tx-write-2331bf0/).
tx.rs reuses their trace sink, field and header helpers. verify.py imports
the same Rust build driver and ELF object reader.

## Observations

The complete ELF VA 0x2336a80..0x2336d51 FDE checks byte +11 of the
serializer and requests a two-element map or array. It writes the signature
at +0xe0 via 0x298e800 before dispatching on the first word of the record.
Only map mode emits the outer keys `signature` and `transaction`. Both modes
emit an inner single-entry map and pass the payload at +0x10 to the body.
The indirect jump at 0x2336b78 indexes five signed offsets at 0x5ea7e4.

| Tag | Key | Compiled label offset | Node branch | Body |
|---|---|---|---|---|
| 0 | Legacy | 0xfa | 0x2336b7a | 0x2331bf0 |
| 1 | Eip2930 | 0x23f | 0x2336cbf | 0x2332eb0 |
| 2 | Eip1559 | 0x1a2 | 0x2336c22 | 0x2332430 |
| 3 | Eip4844 | 0x1f6 | 0x2336c76 | 0x2333150 |
| 4 | Eip7702 | 0x14e | 0x2336bce | 0x2333c30 |

The verifier reads all five PC32 relocations of the compiler's table.
For each slot, the section-relative label equals its addend minus its
byte offset. Independently, the target displacement plus the target table
base minus the FDE start gives the same offset. No target operand enters
the object. records.json retains both sides and all raw instruction differences.
The 20-byte table is checked separately and excluded from function credit.

## Interpretation and limits

The enum and signature arrays model observed alignment and accesses only.
The wire interpretation follows the keys, nested calls and the related
[Vec envelope trace](../evm-tx-type-name-codec-115/). Only canonical tags
0 through 4 are modeled. Recording leaves stand in for encoding and write
errors. Signature contents, complete nested layouts, error payloads, unwind
metadata and integrated behavior remain unresolved. No identity gate change.
Next compare the signature serializer reached at 0x2336b29.

## Evidence

Change types: non-ui

Proof of change: One 721-byte Rust STT_FUNC, 624 raw equal bytes, 609/609
equal outside 28 four-byte PC32 and PLT32 operands. All 17 distinct bindings
are bijective across nine callees, seven literals and one table. bodies.bin
is the unchanged compiler section. No raw-equal function claim.

Test results: Two tests check layout, both modes, all five tags, event order
and every error stop. An altered count fails outside relocations. Changing
a key or swapping tags fails literal comparison. Redirecting one payload
changes the extent. Adding a Legacy key separately tests rejection of
the altered compiler jump table. A second build reproduces both records
and object bytes.

Runtime logs: [offline.log](offline.log) records versions, offline tests and
negative results. Run here with pyelftools 0.33. The compiler driver uses
rustc 1.95.0, edition 2021, -O, one codegen unit, binary crate and object
emission. No captured code executes.

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
