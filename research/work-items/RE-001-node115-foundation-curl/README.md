# RE-001 · Node #115 curl preparation and temporary lifetime

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus Foundation work.
Can the four complete builders mapped by [RE-012](../RE-012-node115-curl-options/README.md)
be recovered with one [integrated generic implementation](../../../src/node115-base/src/curl.rs)?

## Observations and interpretation

The [verifier](verify.py) authenticates the captured image, checks the FDEs
and decodes 16 direct calls from their containing FDE starts. At `0x15a3800`
both arms store a present timeout of 5. The arm for incoming byte 4 passes
zero for the last byte to `0x1535930`. Otherwise the original byte goes to
`0x15354f0`. The probe instantiates a four-state enum or an empty struct.
These explain the two different Option encodings. Original source types and
variant names remain unknown.

The rebuilt functions bind u64 Display at `0x1689420`. They begin with
a 15-byte String, append the independent timeout, prepare any temporary
body, then append the output argument. A non-null empty output is present.
The builder passes the path and body reference to a fallible helper with
the source location `base/src/curl.rs:55:13`. On error it frees the path
buffer without installing the guard. On success it appends the JSON
header and data reference before moving the path into the guard. The
last descriptor binds the options and URL. A later failure or dropping
the success result releases the temporary through `0x64e0a28 -> 0x1502b80`.
Cleanup discards an error and frees the path.

| Target starts | Role | Bytes per FDE |
| --- | --- | ---: |
| 0x15354f0, 0x4e4bdb0 | four-state preparation | 1079 |
| 0x1535930, 0x4e4c1f0 | empty preparation | 1053 |
| 0x15393c0, 0x4e51a20 | optional cleanup | 124 |
| 0x14cca90, 0x4ece850 | anyhow format conversion | 31 |
| 0x14cc3a0, 0x4ece5e0 | anyhow allocation | 152 |
| 0x1531e10, 0x4e188d0 | String display | 20 |
| 0x15ebba0, 0x5616320 | str reference display | 19 |
| 0x1538360, 0x4e509a0 | String drop | 21 |
| 0x150bab0, 0x4f2cdb0 | String write_fmt | 19 |

The first six FDEs account for 4,512 Foundation bytes. The other twelve
are dependencies. Previously registered intervals retain their owners.
The [records](records.json) include raw hashes, all masks, destinations,
source symbols, caller evidence and unwind tables. The [unlinked bytes](rebuilt.hex)
contain the same rebuild for each pair, compared separately against
each linked target. All 4,340 bytes outside the 174 four-byte PC32,
PLT32 and GOTPCREL operands agree. The verifier checks each operand
separately, including literal bytes, table slots and the changed source
location. All 368 LSDA bytes agree without masks. Retaining the final
formatted text in a local before building the return value recovered
the store order. A nounwind stand-in for the writer changed the landing
pads. The [driver](driver.rs) permits unwinding and keeps the caller
location observable. [Both rebuilds](validation.txt) reject 42 changes
and 174 redirects. Both also reproduced the new LLVM suffix in two
accumulator symbol records with unchanged machine code.

The [backend](backend.rs) is an offline boundary. No body bytes, file I/O,
URL validation, escaping, subprocess, network or captured execution are
claimed. The distinct writers at 0x15053f0, 0x1505080, 0x50ddcc0 and
0x50de300, suffix generator, removal implementation, and transitive
helpers remain outside the comparison. In particular write_str differs
at equal length and write_char measured 274 versus 270 bytes. Whole-ELF
and Foundation identity remain open.

## Offline replay from the repository root

```bash
stem=research/work-items/RE-001-node115-foundation
p=$stem-curl
for i in c d; do
    w="$PWD/work/curl-$i"
    CARGO_TARGET_DIR="$w/alloc" cargo +1.95.0 build --manifest-path "$stem-registration/Cargo.toml" --release --offline --locked
    CARGO_TARGET_DIR="$w/maps" cargo +1.95.0 rustc --bin map-probe --manifest-path "$stem-map-helpers/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps" "$w/maps/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --features tokio-supervision
python3 -B -m unittest -v tests.test_curl_options_static
```
