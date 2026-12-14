# RE-002 · Unsigned JSON number visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Recover eight [Wave 13](../RE-002-node115-rmp-serde-json-monomorph-census/)
instances of deserialize_number using the locked
[Wave 5](../RE-002-node115-thinlto-wave5-census/) w5_serde_http probe.
Both compiler inputs give the same 389-byte raw code. Three symbols
in one Wave 5 compiler unit share that code and relocation geometry.
Preserve their differing fields in the [report](linked-comparison.json).

| Visitor | FDE starts |
| --- | --- |
| u64 | 0x1d772e0, 0x3ef2dc0, 0x525a380 |
| usize | 0x1705bc0, 0x1d77620, 0x3ef3110, 0x477abb0, 0x525a510 |

## Placement

Exclude all eight measured intervals before resolving addresses.
The 38 uncredited witnesses contain no measurements from this packet.
No earlier lookahead, integer or numeric-alias placement is consumed.

* Each group has one 775-byte lookahead method within 24 KiB.
  Validate it against the rebuilt compiler body, including both
  integer parser references. The string parser uses StrRead. The
  integer method is 390 or 391 bytes. Check its shared error pair.
  Follow the number parser to the exponent method and verify their
  full external compiler layouts. These recover the remaining
  position correction and panic references. The target read.rs
  location at line 570 column 9 and Wave 5 line 597 column 9 differ.
* The probe contains separate local and external Expected tables.
  Each pair references the same 25-byte formatter. Check the compiler
  layout and literal from the serde_core object. The target has 40
  matching tables across ten formatters for `u64` and `usize`.
* Select the local tables in ascending order within 640 bytes after
  each observed de.rs line 611 column 19 record. Require one candidate
  per measured visitor and the corresponding compiler type. For two
  visitors only one further table has the same formatter. For the other
  six require that exactly one other copy is independently referenced
  by a 105-byte invalid-type formatting function. Verify its
  diagnostic text. Retain all alternatives and the callers.
* Three separate complete helpers recover the GOT slots of
  [string parsing](../RE-002-node115-serde-json-reserve-link/),
  [invalid type](../RE-002-node115-json-error-tables-link/) and
  [invalid value](../RE-002-node115-json-numeric-link/).

## Checks

The compiler inputs agree on 2,736 bytes. Applying 40 PLT32, 32 PC32
and 24 GOTPCREL fields gives **3,112 of 3,112 bytes** with no masks.
The eight relocated FDEs and CIEs agree separately. None has an LSDA.
Each one-byte start shift fails. Flipping one bit at every compiler
offset fails or invalidates a relocation. Moving every destination by
eight in separate trials yields 99 differences in 96 trials. The
2,216 alternative binding trials all fail with 6,858 differences.

## Offline replay

Use the cached crates, Rust 1.95.0 and compatible OpenSSL headers
from the [external slots recipe](../RE-002-node115-thinlto-external-slots-link/)
with Python 3.14 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-002-node115-json-number-visitors-link
export OPENSSL_DIR="$PWD/work/w4/openssl59/usr" CARGO_BUILD_JOBS=2
d=$(mktemp -d)
python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d/x86_64-unknown-linux-gnu/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the previous and separate
clean Wave 5 objects. Neither probe nor node was executed. Original
symbol identity, crate revision, data layout beyond the witnesses
and whole-ELF equivalence stay open.
