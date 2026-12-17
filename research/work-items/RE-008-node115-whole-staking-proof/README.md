# RE-008 #3928 · Node #115 staking snapshot value writers

Linux x86-64, ELF virtual addresses, static offline analysis. Base
`b7afab26968638c5f50e58fd5f8796fe725a398a`. Target `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which uncompared staking candidates are actually reached from the
snapshot fields, and can Rust reproduce their complete instructions and bindings?

## Evidence

`offline.log` records three previously uncovered complete FDEs for coordinator
review. No catalogue overlap at the tested revision. The ABCI serializer
0x3d30d90 references stakes and allowed_validators and calls both named map
field writers. Separately 0x420b5f0 calls 0x42261b0, which names
validator_to_stake. The verifier follows reachable direct calls from these
entries. Each field's RIP-relative literal, length and write_str destination
are checked. Intermediate sequence writers also have other paths.

| Field | Field writer → collection → candidate | Bytes | Relocations | Placed differences |
|---|---|---:|---:|---:|
| retired_signers | 0x3d32c00 → 0x412c6c0 → 0x3c392f0 | 303 | 9 | 0 |
| user_states | 0x3d2eab0 → 0x418fb70 → 0x3c38c90 | 346 | 9 | 0 |
| validator_to_stake | 0x42261b0 → 0x4169680 → 0x4226090 | 276 | 8 | 0 |

Observed in these three bodies:

* Encoder byte +11 selects named map versus positional array. The retired
  record takes 20 bytes at +8 through a 42-byte scratch buffer, emits a string
  then the unsigned word at +0. Named keys are validator and last_epoch_round.
  The call at 0x3c393a7 goes via 0x64e4d08, whose ELF RELATIVE addend is
  0x2eabb50 (registered impl-serde to_hex_raw).
* The user row counts two independent nonzero tests, u64 +0 and u32 +8.
  It conditionally writes b as an unsigned integer and l via the Time
  newtype helper using the address at +8. Both absent yields length zero.
* The stake row unconditionally emits e then t from +0 and +8 via 0x3d517e0.
  The named keys and call chain distinguish this otherwise generic pair.

Inferred names follow `src/node115-staking-field-visitors/src/lib.rs` and
`RE-008-alt-bridge-records/harness/l/src/lib.rs` (effective, target).
Balance is a probe name. The economic meaning of b, full Time layout and
original source types are open. The Rust is an independently authored MIT
object probe using the result layout precedent in
`RE-004-i3913-fees-rmp-serializers-wave1`. Opaque writer stubs and the hex
extern model call boundaries only. No runnable serializer or captured execution.

## Comparison and replay

From checkout root with the authenticated FDE index present:

```sh
p=research/work-items/RE-008-node115-whole-staking-proof
make doctor
make verify
python3 "$p/verify.py" >work/whole-staking.log
diff -u "$p/offline.log" work/whole-staking.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log gives versions and rustc flags. The verifier reads the actual
PC-relative .eh_frame records using indexed offsets and checks CIE encoding,
entry and size. Capstone x86-64 walks fallthrough and direct branches from
each entry, treating calls as returning. It does not resolve indirect jumps,
prove path feasibility or claim exhaustive incoming references.

Early public-helper builds yielded 329/334/282 bytes respectively. Private
helpers, scoped temporary storage and localized error propagation recovered
the call forms. A 346-byte variant still differed at 13 non-relocation bytes
until the b load was bound before counting fields. Final comparison covers
821 non-relocation bytes and 104 bytes of compiler relocation fields. For
each object symbol or literal, apply S + A - P (GOT slot for GOTPCREL)
and compare the entire body. No byte masks remain. These are target-informed
placements, including repeated short literals, not independent predictions
of linker layout. The two negative tests flip one bit in copies of the real
retired body at +0 (opcode) and +0x30 (map displacement).

## Scope and remaining dependencies

The mapped packet's 632 extents intersect 550 exact staking and 13 other-only
catalogue ranges, leaving 69 without an exact window before registration.
This is a snapshot comparison. Three candidates would reduce that set to 66.
The chain independently reaches eight caller FDEs including seven outside
the inventory. ABCI owns three registered upstream bodies and foundation
has the 0x4169680 collector and five helper bindings. The two 2,120-byte
collectors 0x412c6c0 and 0x418fb70 need comparison including their alternate
calls to 0x3c390c0 and 0x3c38a80. Also open are 0x420b5f0, 0x42261b0 and
the 626-byte 0x3d517e0 unsigned writer (see RE-015-rmp-write-uint-b-115
for behavioral evidence). No transitive helper, data layout, unwind byte,
whole-ELF or full module closure claim. The mapped outbound leads and
shared ownership still preclude a denominator. Identity remains false.
