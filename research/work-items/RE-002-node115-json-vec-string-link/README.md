# RE-002 · String serialization to a byte vector

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Reproduce the [Wave 4](../RE-002-node115-zforks-wave4-byte-matches/)
serialize_str method at 0x173d560. The
[integer writer probe](../RE-002-node115-json-vec-integers-link/)
also emits this method. Verify the full 708-byte compiler input and
all thirteen relocation positions against the earlier record.

## Placement

Exclude the whole measured method from the placement reads.

* Locate the 256-byte escape table and sixteen lowercase hex digits
  together. Require one complete 272-byte match, check adjacent GOT
  slots and reject each single-byte corruption.
* Resolve memcpy through the unique GLOB_DAT entry by dynamic name.
* Compare the [34 reserve methods](../RE-002-node115-sort-reverse-link/)
  against their complete 142-byte target FDEs. In the surrounding
  8 KiB on each side, filter direct calls to these methods. Decode
  from the external FDE starts and require agreement of the two
  closest calls before and after the measured method. All four refer
  to 0x16e0cd0. Their locations and body hashes are retained in the
  [comparison](linked-comparison.json).

The unlinked method agrees on 656 bytes. Applying seven GOTPCREL
and six PLT32 fields reproduces **708 of 708 bytes** without masks.
The CIE and relocated FDE also agree. There is no LSDA. A one-byte
start shift fails. Every one-bit corruption at a compiler offset
fails or invalidates a relocation. Changing each destination by
eight gives thirteen differences in thirteen trials. All 212
alternative bindings fail with 743 different bytes.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached crates
from the [probe lock](../RE-002-node115-json-vec-integers-link/probe.lock).

```sh
set -e
p=research/work-items/RE-002-node115-json-vec-string-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/a"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d/b"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares two existing separate
compiler roots. Neither node nor probe was executed. This result
covers one method. Other monomorphizations, dynamic library identity
and whole-ELF equivalence remain unresolved.
