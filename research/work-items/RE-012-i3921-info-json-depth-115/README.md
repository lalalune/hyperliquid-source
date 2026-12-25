# RE-012 · Which ignored /info values can #115 actually read?

Component `info-api` (#3921). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference revision `324a6d521c8f3e610b9be9b11064ad2159a9c8b7`.

## Result

An unknown member is buffered before the internally tagged request is
dispatched. Its value can fail parsing even though the selected handler
never uses it. The previous scanner accepted `{"type":"meta","x":1e309}`
and allowed up to 128 containers **inside** the request. Its first-value
fallback disagreed with the ordinary path by one level.

[probe.rs](probe.rs) compiles the repository's actual
[hl-node reader](../../../src/hl-node/src/info_request.rs) with its vendored
Serde and serde_json, and calls `InfoApiServer::handle_post` in memory.
It compares HTTP status and, for a refusal, the response text. No socket,
captured binary, external data or network access is needed.

| Cases | Mismatches before | Mismatches after |
|---|---:|---:|
| 96 nested values | 21 | 0 |
| 468 numeric and quoted values | 106 | 0 |

The nesting cases vary array, object and mixed containers, the position
of the tag, deep siblings and trailing text. Each numeric token occurs
directly, inside an array and object, and as a quoted string. Controls
include signed overflow, underflow, zero, long integer prefixes and values
around the binary64 limit.

## Observations from the target

[check.py](check.py) verifies the digest, maps linked virtual addresses
through file-backed ELF segments and checks 74 selected instructions and
table entries. Each one-byte change is tested in memory after digest
validation. The [log](offline.log) records the results.

- The reader initializes a word at 0x2e45c13. Relative to the argument
  at rsp+0x50, the byte at +0x38 is zero and the byte at +0x39 is 128.
  The call chain through 0x2692440 and 0x273ebc0 reaches the tagged
  reader at 0x26f8c40. The brace entry of table 0x5f3954 leads to
  0x26f914f. It decrements before testing for zero and restores on return.
- Non-tag values go through 0x1fb0d00, 0x1dbdb50 and 0x26fc5c0 to
  0x2631fc0. Table 0x5f2688 selects the array and object guards at
  0x2632105 and 0x2632446. Both decrement the same budget, use code 24
  on exhaustion, recurse through the checked calls and restore on return.
- Both number signs reach 0x1d761f0. The integer and fractional exponent
  paths call 0x1d76760. The large-scale test at 0x1d7689f compares against
  309. Zero survives. The multiplication at 0x1d768ff is followed by an
  infinity check and error 14. RELATIVE slot 0x64e1330 targets 0x945558.
  All 309 factors agree with rounded integer powers of ten. See also the
  [number suffix analysis](../RE-015-chain-codec-115/json-payload-exponent/)
  and [HTTP rejection paths](../RE-012-i3929-info-request-body/).

## Interpretation and limits

The scanner now counts up to 127 open containers including the outer
object, leaving 126 for a field. For numeric validation it only needs to
detect overflow. It counts discarded integer places and keeps the longest
prefix fitting u64. Even u64::MAX times 10^288 is finite. The 20 factors
above that bound cover the remaining finite nonzero cases.

The reference is a second source implementation. The static checks cover
selected branches, not all paths through the deserializer. This does not
measure executable byte identity, helpers, relocations or whole-node
behavior. No masks or gate changes. A remaining question is which error
wins when two different malformed fields are present.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust/Cargo 1.95.0, run

```sh
p=research/work-items/RE-012-i3921-info-json-depth-115
python3 "$p/check.py"
cargo +1.95.0 run --offline --locked --manifest-path research/work-items/RE-012-i3921-info-json-depth-115/Cargo.toml --target-dir work/info-depth/oracle/target
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml -j 3
python3 -m unittest discover -s tests -p 'test_info_api_crate_115.py'
```

For the negative control copy only this packet onto the base revision,
use a fresh build directory and run the same probe. It reports the 127
differences and exits unsuccessfully. The manifest pins the probe, its
lockfile and the captured output.
