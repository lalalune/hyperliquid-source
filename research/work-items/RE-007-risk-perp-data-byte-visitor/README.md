# RE-007 #3916 · Which PerpData fields can be absent in the byte reader?

Risk allocation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 374576efa1. One complete dependency FDE at ELF VA
[0x184f600, 0x184f9d3), file [0x184e600, 0x184e9d3). This is the
Serde visitor for a slice of bytes with rmp-serde errors. It is separate
from the normal MessagePack array and map paths.

## Evidence

The [inventory](../RE-007-node115-risk-function-inventory/inventory.tsv)
identified the type by string. The [ownership table](../RE-001-node115-function-owners/type-owners.tsv)
marks PerpData as split. Its owners.tsv.gz row for 0x184f600 is a risk
lead. The [order decoder packet](../RE-008-fam-a-order-decoders/)
attributes the parent and other instances to orderbook. This comparison
uses the inventory allocation for a vendored dependency only. It does
not settle first-party ownership. The parent FDE [0x18e0910, 0x18e1e9a)
calls this reader at 0x18e1bb5. Its two length errors use descriptor
0x641f1d0, which points to the 31 bytes `struct PerpData with 5 elements`
at 0x5cb0a0. Both reach the call at 0x184f633 to 0x17fbb40.

| Index | Evidence in the byte visitor | Inferred field |
|---|---|---|
| 0 | Empty at 0x184f641 clears 16 bytes. Vtable 0x642caf8 selects 0x22f56c0. | SideMap, default |
| 1 | Empty at 0x184f656 clears another 16 bytes. Vtable 0x642cbb8 selects the same method. | SideMap, default |
| 2 | Empty at 0x184f67e clears R15. Call 0x184f8d5 selects 0x269e450. | Szi, default |
| 3 | Missing at 0x184f68e reaches ESI = 3. Call 0x184f6b7 selects 0x269cde0. | Px, required |
| 4 | Missing at 0x184f92b reaches ESI = 4. Call 0x184f95e selects 0x25d7460. | RawLeverage, required |

The first two checks are at 0x184f641 and 0x184f656 on a non-null
iterator. A null initial pointer goes directly to missing index 3.
The empty branches do not imply that an empty input succeeds. Each
present byte goes through newtype error handling. No successful
five-byte example is claimed. The writes starting at 0x184f96c put
the two 16-byte values at output +8 and +24, Px at +0, Szi at +40
and RawLeverage at +48. The error path writes zero at +0.

The [earlier schema](../RE-001-node115-state-rmp-readers/harness/l/src/book.rs)
at 69c5d33ad7 supplies the candidate field names and order. It marks only
position with a default. The two SideMap methods select identical text,
so this comparison cannot distinguish Ntl from Sz. Names, signedness,
inner quantity validation and aliases in map mode remain unproven.

## Parent controls

[The parent trace](parent.log) checks the other two paths without
registering the parent again. Array length comparisons at 0x18e0a88
through 0x18e0b57 send 0 through 3 to missing index 3, and 4 to
missing index 4, conditional on successful preceding reads. The two
SideMap calls and the Szi call have matching name pointers and direct
callees on the map path. This supports default handling independently
of the derived byte visitor.

The empty map branch at 0x18e0a2e clears two 16-byte slots and R14
before the required field checks. On map completion 0x18e18d7 clears
R14 before a conditional load. The two absent-side branches at
0x18e18f3 and 0x18e19d1 reach zero stores to stack +0x110 and +0x160.
The required field branches at 0x18e15b4 and 0x18e15bd select the
one-byte names `p` and `l` and the missing-field template at 0x4325c4.
Five more controls corrupt two length checks, both missing indices
and the map branch. No full map key or duplicate policy is inferred.

## Implementation and comparison

[lib.rs](lib.rs) uses the lock and manifests from the
[reader workspace](../RE-002-node115-elf-rmp-message-readers/).
The verifier creates temporary copies under work/, supplies the library
and a root that takes function pointers, and leaves vendored code intact.
Two clean builds use rustc 1.95.0, opt-level 3, 16 CGUs, checked overflow,
ThinLTO, v0 symbols and a no-op linker. No probe or captured binary runs.

The default visit_u8 implementation produces 756 bytes. The explicit
inlined implementation rejects unsigned bytes with Serde invalid_type.
Requiring both SideMaps with the same inlining gives 873 bytes.
The selected symbol is 979 bytes. [records.json](records.json) reports
904 raw equal bytes and 899/899 equal outside 11 PC32, six PLT32
and three GOTPCREL fields. All are four bytes with addend -4.
[visitor.bin](visitor.bin) holds the complete compiler output.
The verifier checks every destination separately, all 16 decoded
CFI rows and the absence of target LSDA. The 27 rejected mutations
cover all references, both missing indices, entry, a result store,
truncation, a removed field and a changed addend.

The three previously registered 114-byte readers each agree at 95 raw
and all 94 unmasked bytes. Their five references include a type-specific
vtable. The verifier follows the six vtables including those for both
SideMaps and the length error, checks method code and type strings, and
checks the 16-byte Display thunk at 0x2d49fb0. No helper is registered
again. The invalid-type template at 0x44f07a agrees. The overflow
Location at 0x642e2b8 agrees on src/de/value.rs and 1096:17, with
different path prefixes. GOT slots 0x64dfed0 and 0x64df520 resolve
to 0x5c4f380 and 0x1681da0 respectively.

## Reproduce

Run at repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU readelf 2.42. The exact locked offline Cargo
command and raw bytes are in [offline.log](offline.log). Initial
export adds `--write` before registration and `make catalogue`.

```sh
p=research/work-items/RE-007-risk-perp-data-byte-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --baseline
python3 -B "$p/parent.py"
python3 -B "$p/register.py"
make verify catalogue-check
```

One relocation-qualified dependency window, zero raw matches and zero
unmatched selected windows. No first-party credit or gate change.
Remaining gaps include invalid_length, custom error allocation, the
GOT callees, raw CFI encoding and whole-ELF placement. Next bind the
parent's key dispatch to aliases and duplicate-field errors.
