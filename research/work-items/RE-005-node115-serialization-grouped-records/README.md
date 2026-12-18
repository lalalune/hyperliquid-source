# RE-005 grouped scalar decoders at 0x2e41660, 0x2e41ae0 and 0x5968d20

Serialization, #3929 / #3907. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `5978c354e7b99cf9945660656bae326472edcff3`. Static ELF reads and
independent Rust object builds only. No gate change.

## Evidence

Can the two record decoders in the caller at ELF VA 0x2b6aea0 and the related QC
decoder reproduce the separate error paths for the first two scalars?
The [caller census](../RE-005-node115-serialization-caller-frontier/census.json)
identifies the primitive edges. The [previous QC comparison](../RE-008-node115-consensus-qc-reader/README.md)
left 33 non-relocation bytes different. All three starts were unregistered.

| ELF VA, half-open | Layout name | Raw equal | Equal outside PLT32 | Calls |
| --- | --- | ---: | ---: | ---: |
| 0x2e41660..0x2e41890 | RecordHash | 532/560 | 532/532 | 7 |
| 0x2e41ae0..0x2e41ce1 | RecordOuter | 493/513 | 493/493 | 5 |
| 0x5968d20..0x5968f0e | RecordQc | 466/494 | 466/466 | 7 |

Observations from the measured code and [records.json](records.json), with
all addresses in the original ELF coordinate system:

* At 0x2b6b394 the caller invokes RecordHash. It reads 20 bytes through
  0x2cd7d20, five u64s through 0x2cd7ac0, then 32 bytes through 0x2cd7ca0.
  The first two scalar failures go to 0x2e417c8 and the remaining three to
  0x2e417fd. The byte comparison for scalar success is against 18. The
  32-byte result instead branches on 1 for error. Success writes the hash
  at +8, scalars at +40 through +72, address at +80 and zero at +0.
* At 0x2b6b0cf the same caller invokes RecordOuter. After the address and
  three scalars, 0x2e41b9f calls 0x2e3c2e0. Failure propagates the niche
  0x8000000000000001. Success places the 104-byte QC at +0, scalars at
  +104, +112 and +120, then the address at +128.
* RecordQc is called at 0x4e051f6, 0x4fbb1de, 0x5968f50 and 0x59d5fb7.
  Here the five scalar calls go to 0x5821250, the fixed read goes to
  0x5821430, and 0x5968e97 calls 0x4de6470 for the voter map. The frame
  reserves 0xb8. The map occupies +0..+32, scalars +32..+72 and hash
  +72..+104. The prior QC reader records the same layout and wire order.

## Implementation and comparison

[records.rs](records.rs) groups the initial two u64 fields in their own
module. The resulting inlined pair has a separate shared failure block.
The address wrappers and fork library come from the repository's
[addr20-u64 harness](../RE-005-node115-serialization-addr20-u64-decode/harness).
The record names and pair abstraction are inferences. The three windows
are allocated to serialization as first-party Decode implementations,
following the [BlockWire comparison](../RE-005-node115-serialization-codec-wave6/README.md).
QC is a consensus data type. This allocation adds no second consensus window.

The [replay](rebuild.py) builds with rustc 1.95.0, edition 2021, opt-level 3,
overflow checks, v0 mangling, an embedded-bitcode rlib and a PIE-model
binary crate with 16 codegen units and --emit=obj. No link or external
crates. [bodies.bin](bodies.bin) concatenates the three unmodified sections
in table order. Each relocation comes from the object and must be a
four-byte R_X86_64_PLT32 with addend -4 on an E8 call. The checker verifies
the compiled symbol family and decodes the target destination for every
site. No placement. All three bodies have exactly one matching FDE among
all same-size FDEs, with no reused comparison body. Zero whole-body raw
matches, three relocation-qualified, zero unmatched in this set. The
[unwind verifier](../RE-005-node115-serialization-unwind-wave2/verify.py)
checks the three zR CIEs and 189 CFA bytes. All three header lookups and
FDE ranges agree. No LSDA, indirect call, data or vtable relocation occurs
in these bodies.

## Reproduce

From the repository root on Linux x86-64 with the versions in
[offline.log](offline.log), run

~~~sh
p=research/work-items/RE-005-node115-serialization-grouped-records
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --controls
python3 -B -m unittest tests.test_serialization_grouped_records_115 -v
objdump -d -Mintel --start-address=0x2e41660 --stop-address=0x2e41ce1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5968d20 --stop-address=0x5968f0e artifacts/node/115/hl-node
~~~

Two fresh builds agree. One codegen unit gives 539, 527 and 503 bytes.
Changing the first byte, last byte or first call displacement of each
target fails validation. The displacement control exercises the binding
check even though comparison masks that field. To regenerate, use
`python3 -B "$p/rebuild.py" --write --controls`, then
`python3 -B "$p/rebuild.py" --register` and `make catalogue`.

## Remaining gaps

The QC type used by RecordOuter calls into a different specialization
at 0x2e3c2e0 (985 bytes, includes collection logic). The local call to
RecordQc models its contract only. The 494-byte result at 0x5968d20
does not cover that destination. The Votes support code follows the
earlier QC packet and is unqualified at 0x4de6470. Primitive destinations
are checked against #115 at each edge, without claiming helper identity
from this build. The next comparison is the inlined collection path at
0x2e3c2e0. Original type declarations, complete caller coverage, final
linkage and the component denominator remain open.
