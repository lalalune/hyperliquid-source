# RE-002. Rust error dispatch in six node #115 tables

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Twelve whole functions compare against [unmodified compiler sections](bodies.bin).
2,175 of 2,526 bytes match directly. All 2,162 bytes outside compiler
relocations match. Thirteen of the 364 field bytes happen to agree.
No complete function is raw equal.

| Probe dependency | Native Error table | FDEs | Bytes | Raw equal | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| lz4_flex 0.11.6 | 0x6496738 | 2 | 555 | 471 | 21 |
| http 0.2.12 | 0x640a100, 0x6444728 | 4 | 83 | 67 | 4 |
| jsonrpsee-types 0.26.0 | 0x64094b8, 0x64bebe8 | 2 | 500 | 424 | 20 |
| ethers-core 2.0.14 | 0x64843e0 | 4 | 1,388 | 1,213 | 46 |

## Attribution

Each [probe](probe.rs) coerces a public error reference to a trait
object. Compiler relocations give the method symbols, field offsets,
widths and addends. The [replay](rebuild.py) checks both Error and
Display tables and each method's complete FDE. It records sibling
comparisons without adding them to the twelve windows. Three cause
methods are core trait defaults. The other nine methods come from
the respective libraries.

* DecompressError Display at 0x4753c10 and Debug at 0x4775890
  both dispatch through five-arm tables. Diagnostic strings identify
  a missing byte, a zero offset and the two bounds failures. The
  output-size case carries expected and actual values.
* HTTP Display at 0x2e505e0 and source at 0x2e505c0 share one
  seven-entry dispatch table. Cause at 0x1734730 and 0x2785cf0
  uses two additional arrays with the same seven pointers in order.
  Replay follows the child Debug methods and checks their names
  against the compiler symbols. The shared functions count once.
* ErrorObject Debug at 0x16bfe00 and 0x5bd7cf0 has three field
  labels, code, message and data. Merged compiler string sections
  require symbol-relative slicing for code and data.
* Eip712Error Display at 0x16a0990 and Debug at 0x4307640 use
  six-way dispatch. Source at 0x4307be0 and cause at 0x4234540
  lead to the same three child Error tables. This comparison
  covers diagnostic methods only.

## Controls and limits

The [records](records.json) include all 91 unplaced fields. Replay checks
48 literals, six jump tables, four HTTP dispatch references and
18 descriptor references. It records the destinations of eight calls,
five GOT references and two formatter pointers. The latter checks
establish target function boundaries. External function identity and
the original linked operands remain open. No placement enters the
source archive. All 2,912 individual bit changes in the 91 fields pass
the masked comparison but change the decoded destination. One opcode
mutation per method fails the masked comparison.

All six TypeId constants differ. Two ErrorObject drops compile to
65 bytes against 74, and the Eip712Error drop compiles to 68 against
166. The [records](records.json) retain these misses and four earlier
Wave 20 A negatives. This does not establish the exact original release
of any of the four libraries.

## Offline replay

Use Linux x86-64, rustc 1.95.0 and Python 3.14 with pyelftools 0.33.
The checked [object hashes](objects.json) come from two independent
runs against the [sv1](../RE-002-node115-thinlto-std-vendor-census/sv1/)
and [w3_revm41](../RE-002-node115-thinlto-wave3-census/w3_revm41/)
harnesses. Repeat with a fresh build directory to reproduce the
[paired log](offline.log). The captured node and probes do not run.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-diagnostic-tables
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
build=$(mktemp -d "$PWD/work/diagnostics.XXXXXXXX")
for name in RE-002-node115-thinlto-std-vendor-census/sv1 RE-002-node115-thinlto-wave3-census/w3_revm41
do
    CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path "research/work-items/$name/Cargo.toml" --release --locked --offline \
        --target x86_64-unknown-linux-gnu
done
python3 -B "$p/rebuild.py" "$build"
```
