# RE-010 · #3912 · Standalone signer dispatch on node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `71083c569`. Scope is the complete standalone signer FDE and its
92 jump-table entries. Change type is non-UI.

| FDE | Raw equal | Equal outside RELA | Equal after placement |
| --- | ---: | ---: | ---: |
| `0x36c2050..0x36c2f99` | 3,821/3,913 | 3,821/3,821 | 3,913/3,913 |

## Observations

The table at `0x79a9f0` routes 70 indices directly to `0x36aadf0`.
The low 134 vote words select index 20. Each of 21 arms calls a distinct
child via a GOT slot in `0x64e8d68..0x64e8e10`. Arguments include action+8,
the zero-extended chain byte and the original suffix and signature pointers.
A successful result has tag 418. The next byte selects between returning
the 20 address bytes and invoking the direct signer on the original action.
Error results retain the two-byte tag and 110 payload bytes.

Index 52 calls a child here and takes the direct route in the
[multisig payload dispatcher](../RE-010-i3912-multisig-payload-match/README.md).
Index 81 reads the suffix word at +16 and compares the action word at +152.
Equality reaches the direct signer. Inequality writes tag 96 and byte 0
without either call. The remaining 109 bytes are untouched.

## Reconstruction and proof

[source.py](source.py) instantiates the [Rust action schema](../../../src/action-dispatch/src/dispatch.rs)
with the [existing carrier](../RE-010-node115-dispatch-switches/roots.rs)
and the standalone column of [routes.tsv](../RE-005-node115-action-signing/routes.tsv).
It uses the action-wire [optional signer helper](../../../src/action-wire/src/payload_recovery.rs)
in each checked arm. The [Rust harness](dispatch.rs) represents child
results with endpoint errors and the nonce variant. The signature argument
carries observations and deterministic child replies. These stand-ins
describe the tested interface. Original Rust type identities remain open.

[check.py](check.py) compares two independently compiled objects, checks
that the linked test archive contains the measured object, and compares
the entire dispatch STT_FUNC with the exact target FDE. It reuses the
[companion verifier](../RE-010-i3912-multisig-payload-match/verify.py)
for compilation, table relocation and placement. The mask covers only
23 four-byte RELA fields with addend −4. One PC32 reference binds the
table, one PLT32 call binds the direct signer, and 21 GOTPCREL calls bind
the typed children. The 92 table offsets, dynamic relocation destinations
and referenced FDE starts are independently checked. No table bytes earn
code credit.

[Raw comparisons](records.json) include the target, rebuilt object hashes,
relocations and a failed source-order control. Loading the embedded nonce
first gives equivalent results but changes nine non-relocation bytes at
offsets `0x858..0x861`. Putting the suffix nonce first reproduces the
target load and memory compare. The [object code](rebuilt.hex) is the
original unplaced Rust output.

## Offline tests and limitations

[Validation log](validation.txt) covers the [Rust cases](cases.rs) and
[static target replay](oracle.py). Seven child scenarios exercise all
92 indices, all 134 low vote words and seven extra nonce pairs. They cover
present zero and nonzero addresses, absent signers, errors 0 and 417 at
both boundaries, and high and low bit differences in either nonce.
All 1,631 traces agree, including 42 nonce rejections. Controls reject
one changed byte at each position, displaced operands and table entries,
and truncation. Only the independently built Rust code executes.
Callee internals, actual signature validity, and whole-component and ELF
identity remain open.

```sh
d=research/work-items/RE-010-i3912-standalone-signer-match
uv run --offline --with pyelftools==0.33 python -B "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/action-wire/Cargo.toml
```
