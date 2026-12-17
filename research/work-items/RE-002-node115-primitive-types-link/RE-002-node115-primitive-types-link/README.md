# RE-002 · Primitive Ethereum types and hexadecimal parsing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [body image](linked-code.bin) matches 16 complete FDEs and 8,220
bytes. Ten upgrade earlier unlinked records. Six add 330 bytes to the
denominator. The unlinked sections initially matched 7,683 bytes.
The [report](linked-comparison.json) separates two previously exact
Rust core helpers at 0x5bb92e0 and 0x5c4d920. No earlier body or
padding receives new credit.

| Components | FDEs | Bytes | New denominator |
| --- | ---: | ---: | ---: |
| primitive-types 0.12.2 and associated core formatting | 13 | 7,019 | 82 |
| rustc-hex 2.1.0 | 3 | 1,201 | 248 |

[Two runs](linked-text.bin) include the previously linked
[parking_lot_core](../RE-002-node115-parking-lot-link/README.md)
and [percent-encoding](../RE-002-node115-percent-parking-link/README.md)
methods, as well as rustc-hex's local next_code_point implementation.
GNU as and Rust LLD regenerate the padding from aligned sections.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5bb6070 | 0x5bb8b10 | 26 | 10,912 | 198 |
| 0x5c4d920 | 0x5c4de70 | 4 | 1,360 | 19 |

## Section selection and controls

* The [smaller probe](probe/Cargo.toml) and
  [larger probe](full/Cargo.toml) retain the same Rust formatting
  and parsing methods. The latter enables the RLP, serde, scale-info
  and byteorder features. The smaller build yields different machine
  code outside relocation fields for div_mod and the H128 and H256
  parsers. All three differences are retained. The larger build matches
  all three earlier source section hashes. Their dependencies include
  an already linked compiler-builtins __udivti3 at 0x63efec0 and the
  [URL proof](../RE-002-node115-url-text-link/README.md) for shift overflow.
* The three LowerHex adapters in the smaller object are in H160, H256,
  H128 order. The two nine-byte shims both reference consecutive GOT slots
  directly following div_mod, in that same relative order. The middle
  H256 specialization has a unique 163-byte shape. Swapping the two
  short destinations fails. With all three helpers fixed, the verifier
  separately links the three real H128, H160 and H256 Debug methods.
  Only H160 matches 0x5bb78a0. This selects an implementation compatible
  with the raw bytes. The original Cargo graph and linker command remain
  unknown.
* The [word probe](probe/src/bin/ptword.rs) supplies the macro-generated
  assertion between the two short formatting literals and the Debug and
  Display strings. The contiguous source sequence occurs once. The
  eight-byte formatting word has five copies but only one is aligned.
* The [error probe](probe/src/bin/pterror.rs) retains the four rustc-hex
  sections in order. Debug and Display emit equivalent code. Each literal
  placement is recovered by linking the other complete FDE against both
  possible occurrences. The next_code_point helper is the first section.
  Its other two possible addresses fail. The Rust enumerate.rs panic
  location immediately precedes the two vendor locations at lib.rs
  254:40 and 254:63. All 22 alternate positions fail.
* [The verifier](rebuild.py) retains all 162 individual source field
  shifts, 46 alternate placements and the separate specialization and
  string trials. No target instruction operand supplies a field.
  Two intervening FDEs at 0x5bb8b10 and 0x5bb8e10 remain unattributed.
  Neither the probes nor the captured node were executed.

## Reproduction

Use Rust 1.95.0, GNU as, Rust LLD and Python with pyelftools 0.33 from
the checkout with all locked archives cached. Build logs and both
replays appear in [offline.log](offline.log) with local paths shortened.

```sh
p=research/work-items/RE-002-node115-primitive-types-link
base=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/build" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
git show 6919e9454b898fd8e116fda18a749b37eb2a0895:research/byte-windows.json > "$d/latest.json"
bash "$base/compile.sh"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [Parity MIT notice](LICENSE-MIT) has Git blob
`b2d52b66d1871576aa7d3517d19e28dfeef0ed16` in all three archive
revisions of parity-common for
[primitive-types](https://github.com/paritytech/parity-common/blob/5bfb87dc1dccdf392f32c589b1d734a1cf814261/LICENSE-MIT),
[fixed-hash](https://github.com/paritytech/parity-common/blob/6aa58bfeaa870b4f7387e50319004151443f7297/LICENSE-MIT)
and [uint](https://github.com/paritytech/parity-common/blob/c41d51df8a314150c46cbbff31f8140a35dfb02c/LICENSE-MIT).
rustc-hex retains its [MIT](RUSTC-HEX-LICENSE-MIT) or
[Apache-2.0](RUSTC-HEX-LICENSE-APACHE) terms. Rust retains its own terms.
These measurements cover only the listed methods and adjacent runs.
Whole dependency and whole-ELF equivalence remain open.
