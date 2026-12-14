# RE-002 · Skipping JSON values

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Rebuild the [Wave 2 compiler inputs](../RE-002-node115-zforks-wave2-byte-matches/)
and preserve all five existing [window IDs](windows.json). Four
serde_json::Deserializer::ignore_value methods at 0x1575400,
0x1d75560, 0x3ef1b00 and 0x52590c0 each span 1,516 bytes.
The 1,598-byte serde_core::de::MapAccess::next_value specialization
at 0x16ff3c0 contains an inlined value parser.

## Placement

Exclude all five measured code ranges while collecting the 39
external witnesses in the [report](linked-comparison.json).

* Each 586-byte ignore_integer method shares both error targets
  with one 834-byte number parser in the preceding interval.
  In the region with two number parsers the error pairs differ.
  Both exponent references must agree. The 648-byte exponent
  supplies the read.rs pointer and confirms the addition panic.
* Check the [string skipper](../RE-002-node115-serde-json-reader-link/)
  and [panic function](../RE-002-node115-sysroot-call-link/)
  through unique full FDEs and GOT slots. Use two nearby paths of
  direct branches per region to identify the allocator helper. The
  two paths near 0x1d75560 each require four edges. Require a common
  destination and a unique exact 142-byte body in the
  [reserve comparison](../RE-002-node115-sort-reverse-link/).
* Generate 33 branch targets per compiler table using section
  relocations, validating each instruction boundary. Require a
  unique aligned dispatch table per address. The unreachable
  diagnostic has 151 copies in .rodata. The placement rule chooses
  the first matching literal after each table within 16 KiB. The five
  distances from the table starts are 1,343, 1,262, 11,648, 11,816
  and 728 bytes in ascending function order. This is an observed
  data-order relationship for these five instances.
* Derive two de.rs panic pointers from the number parser's adjacent
  records. Public lines 1184 and 1174 correspond to 1186 and 1176
  in the target. The columns agree. The read.rs record has line 570
  column 9 in both builds. The source paths differ.

## Checks

The compiler inputs agree on 7,387 bytes. Applying 30 PC32, 25
GOTPCREL and 20 PLT32 fields gives **7,662 of 7,662 bytes** with no
masks. The five relocated FDEs and CIEs agree separately. None has
an LSDA. One-bit mutations at every compiler input offset fail or
invalidate a field. All 660 single-byte table corruptions and five
one-byte start shifts fail. Moving each destination by eight gives
78 differing bytes in 75 trials. All 1,150 alternative binding trials
fail with 3,977 byte differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0 with cached Wave 2
dependencies. A shared object root produced by the
[integer replay](../RE-002-node115-json-integer-parsers-link/) also works.

```sh
set -e
p=research/work-items/RE-002-node115-json-ignore-values-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
python3 -B "$p/rebuild.py" --objects "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained objects and
an independent rebuild. Neither probe nor node was executed. Full
dependency revision, complete data identity, remaining methods and
whole-ELF identity stay unresolved.
