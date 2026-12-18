# RE-007 #3920 · DEX kind visitors with unlinked MessagePack errors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9651225dfb. Can one independently compiled visitor explain both
upper variant readers while distinguishing their error calls?

## Evidence

Change types: non-ui

Proof of change: The [earlier ledger](../RE-001-i3920-dex-registry-relocations/)
used placed operands at both addresses. Each existing interval now uses
the [unmodified object body](body.bin) rebuilt from [this MIT probe](probe/src/main.rs).
The registry preserves both predecessor records. Two relocation-qualified
visitors, 118/134 bytes equal raw, 118/118 outside RELA, zero fully raw
matches. No new starts. This removes 16 bytes of placed agreement.
The [records](records.json) include both raw difference lists and the
separate vendored helper comparisons.

Test results: Two fresh Rust 1.95.0 release builds agree. The two Rust
tests check exact names and seven rejected strings, including case,
length, embedded NUL and non-ASCII inputs. Flipping one bit in each of
398 visitor and dependency bytes fails verification. All four swaps of
a table or error endpoint pass the ordinary mask and fail the binding
check. Each interval has exactly one registry owner before and after.

Runtime logs: [Offline replay](offline.log) includes build commands,
versions, control results and the upper closure audit. From this directory
run `python3 verify.py`, `cargo +1.95.0 test --offline --locked --manifest-path probe/Cargo.toml`
and `sha256sum -c MANIFEST.sha256`. The --prepare mode requires the old
placed entries. No captured code ran.

## Observations

| Inbound call | FDE start | Variant table | unknown_variant | Display | custom |
| --- | --- | --- | --- | --- | --- |
| 0x336aa36 | 0x4440220 | 0x648a408 | 0x2f7fef0 | 0x46dd7f0 | 0x3046740 |
| 0x4b04096 | 0x5469f10 | 0x64a9c20 | 0x47d2d80 | 0x5616320 | 0x4892290 |

Each visitor tests length four and compares the two little-endian words
for Main and Hip3. The output words are 9 and 0x109. On error, +35
is a PC32 reference to two string slices and +49 a PLT32 call to the
Serde error constructor. Both operands span four bytes with addend -4.
The two tables each resolve through RELATIVE entries to the same ordered
four-byte strings at 0x45a148 and 0x45a1b0. The object table independently
resolves them via two absolute relocations into read-only data.

The probe uses vendored serde 1.0.229 and rmp-serde 1.3.0. Its
unknown_variant symbol resolves to a 132-byte definition in another
object. Both target helpers agree on all 108 bytes outside their six
four-byte fields. The verifier checks the two format literals, both
Display references, the custom call and OneOf via GOT 0x64dfee0
to 0x5c4f1a0. These witnesses receive no DEX credit. The formatter
and custom bodies, payload decoding and whole-component identity remain
open. For the earlier static cases see the [state codec](../dex-registry-main-hip3-state-codec-115/).
