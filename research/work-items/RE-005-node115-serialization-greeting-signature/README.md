# RE-005 #3929 · Greeting signature callback and its integer readers

Serialization, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c199c93fa3. Does a dedicated greeting build reproduce the 482-byte
callback **with its own 540-byte callee**, down through integer errors?
Static analysis only. One new registration. No acceptance change.

## Evidence

[records.json](records.json) preserves the complete instruction bytes,
object symbols, hashes, incoming references, relocation fields and unwind
programs. [bodies.bin](bodies.bin) concatenates unmodified compiler sections
in the order below. All bounds are ELF VAs, end exclusive. The unwind
header indexes each FDE. All five zR CIEs agree with the target at
0xca6ed8 and all 187 CFA program bytes agree. No LSDA or vtable references.

| Range | FDE | Raw equal | Outside RELAs | Registration |
| --- | --- | ---: | ---: | --- |
| 0x2e3c0f0..0x2e3c2d2 | 0xd993a8 | 474/482 | 474/474 | New |
| 0x2cd7d90..0x2cd7fac | 0xd8bcf4 | 508/540 | 508/508 | Existing |
| 0x2cd7ac0..0x2cd7ba5 | 0xd8bc64 | 213/229 | 213/213 | Existing |
| 0x58225c0..0x58226fc | 0xf9c6ec | 306/316 | 304/304 | Existing |
| 0x5822700..0x582270e | 0xf9c728 | 14/14 | 14/14 | Existing |

The caller at 0x2ce1dc0 loads RDX at 0x2ce21cd and 0x2ce225f before
calls to 0x232cfe0 at 0x2ce21df and 0x2ce2271. The callback calls
0x2cd7d90 at 0x2e3c108 and 0x2e3c14c. The [vote tuple probe](../RE-005-node115-serialization-vote-triples/)
also matched this callback outside the displacements, but its group
reader measured only 338 bytes. That probe credited 0x542efe0, which
calls 0x5821540 twice (479 bytes). Here a separate Rust implementation
and object build bind both calls by symbol to the reproduced 540-byte
function. The checker rejects the alternate destinations even though
the 482 unlinked bytes coincide. No sibling or helper is registered here.

## Implementation and comparison

[greeting.rs](greeting.rs) decodes the two four-word arrays and trailing
byte via a tuple. [array.rs](array.rs) adapts the MIT [RE-008 collector](../RE-008-node115-consensus-signature-limbs/limbs.rs)
to generic Decode and keeps a short-input reader in the fork library.
The inferred source split makes both varint calls through the GOT.
Without that library root the scalar measures 224 bytes. Returning
DecodeError directly in an exploratory build matched the 14-byte length
but wrote the tag last. Returning a generic Result writes tag 3 first
at 0x5822703, then expected and observed integer kinds at +1 and +2.

The 17 zero object fields are four bytes each with addend -4. The
checker resolves six PLT32 calls to the actual compiled symbols, four
PC32 data references and seven GOTPCREL calls. It checks all eight
relative table entries at 0x60be8c and 0x935c24 against object section
relocations and instruction boundaries. Dynamic RELATIVE records bind
0x64e6c38 to 0x58225c0, both 0x64e6c40 and 0x64e7f78 to 0x5822700,
and the panic slots 0x64df830 and 0x64df848 to 0x1680c10 and 0x1681e40.
The two panic Locations point to fork de/impls.rs line 499 column 20
and de/decoder.rs line 93 column 13. The build has different paths and
coordinates (bincode_fork.rs at 512/40 and 175/13). Panic implementation
identity, final layout and linked data equality remain open.

Static boundary observations follow the target instructions. Each group
precharges 32 bytes in mode one. Above MAX-32 the addition fails before
the store at 0x2cd7dbf. A sum above the bound fails after that store.
Each read refunds eight bytes before the scalar charge. The scalar uses
a nine-byte lookahead. The two tables dispatch markers 251 through 254.
Group errors skip the trailing byte. At 0x2e3c20f MAX fails before
increment. At 0x2e3c21d the store precedes the old-count >= limit test,
so an old count one below a positive limit passes. Zero remaining input
branches at 0x2e3c22d. Otherwise 0x2e3c237 reads an unrestricted byte
and advances the slice. No cryptographic checks or target execution.

## Reproduce

From the root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools, GNU ar and rustc 1.95.0. [rebuild.py](rebuild.py) reuses
the MIT RPC fork assembly and wave 2 frame reader. Edition 2021, v0
symbols, opt-level 3, overflow checks on, one CGU and embedded bitcode
for the rlib, 16 CGUs and ThinLTO for the object-only caller. No Cargo
dependencies. [offline.log](offline.log) covers two identical builds,
the 224-byte negative and 27 rejected corruptions (first and last byte
of each function and a nonzero byte in every relocation field).

```sh
p=research/work-items/RE-005-node115-serialization-greeting-signature
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_greeting_signature_115
```

Regenerate with `--write --controls`, register with `--register`, then
run `make catalogue`. Next compare the enclosing 0x2ce1dc0 decoder
with both vector calls retained. No full-component identity claim.
