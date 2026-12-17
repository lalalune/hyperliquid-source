# RE-002. Rust Error dispatch through matching TypeId values

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Thirty-nine complete .text FDEs match 83/83 [compiler bytes](bodies.bin).
These are very short methods. The evidence for their roles comes from
paired Error and Display tables with identical receiver layouts,
matching 128-bit TypeId data and neighboring accessor functions.

| Slot roles | Unique FDEs | Bytes per function |
| --- | ---: | ---: |
| source | 7 | 3 |
| cause | 9 | 3 |
| source and cause | 6 | 3 |
| provide | 17 | 1 |

## Evidence

The [standalone Rust probe](errors.rs) compiles fourteen standard
error types with Rust 1.95.0. The [replay](rebuild.py) reads the
compiler object directly. It checks the 88-byte Error tables against
their 32-byte Display tables. The drop slot, receiver layout and
Display method must agree. The compiler folds some default source
and cause methods together. Their shared bytes return None. The
provide method returns without modifying the request. Each selected
STT_FUNC spans an entire compiler section with no relocations.

The native census requires method FDEs at offsets 24, 32, 48, 56, 64,
72 and 80 and a Display table pointer at 40. It uses the 14-byte
TypeId and 13-byte description accessor shapes as further filters.
The two accessors must match the compiler outside their individual
PC32 fields. The comparison follows each RIP-relative operand and
checks all 16 TypeId bytes and all 40 default description bytes.
The [records](records.json) retain every accepted table and the 132
other candidates whose TypeId data did not match.

| Probe receiver | Accepted tables |
| --- | ---: |
| std::io::Error | 13 |
| Boxed string error | 7 |
| TryFromIntError | 3 |
| std::fmt::Error | 2 |
| ParseIntError | 2 |
| Utf8Error | 2 |
| SystemTimeError | 1 |
| AddrParseError | 1 |
| TryFromSliceError | 1 |

The io::Error source and cause methods are external compiler
references and stay outside this packet. Nine previously registered
short methods retain their IDs and are excluded from the total.
Twenty-six Wave 20 A rejections remain on the affected records.
Only the identified standard library dispatch roles are compared.
The type IDs describe this compiler build. No stable ABI, exclusive
method ownership or whole-program equivalence is inferred.

The replay rejects 4,096 one-bit mutations of the accepted TypeId
data, 664 bit flips of the measured functions and 78 extent changes.
The [offline log](offline.log) covers two fresh independent builds.
The replay never runs the captured node or compiles an executable.

## Offline replay

Use Python 3.14, pyelftools 0.33 and rustc 1.95.0 on Linux x86-64.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-error-slots-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
build=$(mktemp -d "$PWD/work/error-slots-raw.XXXXXXXX")
python3 -B "$p/rebuild.py" "$build/a"
python3 -B "$p/rebuild.py" "$build/b"
cmp "$build/a/node115_errors.o" "$build/b/node115_errors.o"
```
