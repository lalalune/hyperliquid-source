# RE-001 Bucket timestamps and bounded error formatting

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3`. This packet follows the failure branch left outside the checked fast-path API in the integrated bucket guard and identifies the formatter and its three dispatch methods. All comparisons use the static ELF and machine code from the integrated Cargo library.

## Complete bodies

| Target interval, exclusive end | Rebuilt operation | Equal bytes before relocation normalization |
| --- | --- | ---: |
| `0x14c2c50..0x14c2d82` | Current bucket to calendar time, including failure and unwind | 275 / 306 |
| `0x1567a50..0x1567ac8` | Construct the unsigned millisecond range diagnostic | 96 / 120 |
| `0x14ce760..0x14ce7d8` | Format arguments through a 10,000-byte writer and append the exhaustion marker | 100 / 120 |
| `0x14cd3b0..0x14cd3f9` | Consume a UTF-8 string with a shared byte budget | 73 / 73 |
| `0x14c3e40..0x14c3f3b` | Rust core character writer specialized for that writer | 251 / 251 |
| `0x14c3f60..0x14c3f73` | Rust core format-arguments writer specialized for that writer | 11 / 19 |

All six complete FDEs agree outside the compiler's actual four-byte relocations. They contribute 889 previously unregistered bytes, of which 619 come from the reconstructed application methods and 270 from the Rust core trait methods for this writer. The 378-byte Chrono date constructor had already been registered. Its body agrees at 338 raw bytes and everywhere outside its relocation fields.

## Behavior and bindings

The bucket guard multiplies its two stored u64 words, saturating to `u64::MAX` on overflow. The quotient and remainder of milliseconds divided by 1,000 supply whole seconds and subsecond nanoseconds. The success path stores the three calendar words returned to the caller. Its day-constructor call uses `0x64dfff0 → 0x1628f50`. The fast bound `0x292f57ce8accbff` protects the intermediate day conversion. The calendar constructor further restricts the positive range to year 262142. The last valid input is 8,210,266,876,799,999 ms. The next millisecond, large unsigned inputs above `i64::MAX`, and a saturating product all reach the range-error arm. [Previously reconstructed day constructor](../RE-014-daycount-date-115/README.md)

The failure arm receives a reference to the original or saturated unsigned value, formats `from_unix_millis: out-of-range input {ms}`, writes the error tag, and returns the error payload. The bucket caller unwraps with a Location at `base/src/bucket_guard.rs:66:84`. The ELF unwind stub resolves through a JUMP_SLOT import to `_Unwind_Resume`. The panic payload vtable has size 8 and alignment 8. Its destructor and Debug slots resolve to `0x14c4a40` and `0x1457040`. The Rust source has a different panic Location. The recorded vtable edges establish the dispatch destinations. Complete identity of the Debug and destructor implementations remains open.

The diagnostic installs a bounded Display wrapper in its argument list. Its formatter initializes a writer with 10,000 bytes. String writes subtract the byte count, or back up to the previous UTF-8 boundary and exhaust the budget. Once exhausted, later writes succeed without forwarding more bytes. The formatter writes the five bytes `[...]` when the remaining count is zero, including an exact fit. Both content and suffix write errors propagate. The timestamp diagnostic itself is always shorter than the budget. The boundary tests exercise the shared adapter directly.

The associated writer vtable at `0x63fa498` has a null destructor, size 16 and alignment 8. Three RELATIVE relocations at +24, +32 and +40 bind the string, character and arguments methods in that order. The arguments method references this same vtable. The replay follows the object vtable's actual symbols to select the two core specializations. This matters for the 19-byte forwarding method, whose instruction shape recurs elsewhere.

The target error constructor at `0x14cbdd0` is 110 bytes. The observed object callee is `anyhow::Error::msg::<String>`, 105 bytes. This packet retains both bodies and leaves their identity open. The published anyhow 1.0.86 archive is pinned by SHA-256 `b3d1d046238990b9cf5bcde22a3fb3584ee5cf65fb2765f454ed428c7a0063da` (revision `8ea1819c4c7829d0eb09e54a52806f382b8d445b`). The original version is undetermined.

## Replay

From the repository root with rustc 1.95.0, LLVM 22.1.2 and Python 3.14. The little cdylib retains the public bucket method through its sole exported root. Only the reconstructed library is compiled. The verifier reads the post-ThinLTO, pre-link ELF objects and never loads either the library or the captured node. In a normal release object without cross-crate ThinLTO, the bucket body is the same length with four non-relocation differences at offsets 284 through 287 on the unwind destructor path. Those differences disappear when the crate is linked with ThinLTO. The original link flags remain unknown.

```sh
packet=research/work-items/RE-001-node115-foundation-bucket-timestamp
export CARGO_HOME="$PWD/work/foundation-bucket-identity/offline"
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-bucket-identity/replay-$build"
    cargo +1.95.0 rustc --manifest-path "$packet/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/release/deps" --controls
done
```

[Records and relocation fields](records.json) retain the raw target bytes, source offsets, byte differences and resolved bindings. [Compiler output](rebuilt.hex) is stored separately. [Offline results](validation.txt) include two independent replays, three mutations rejected after authentication, and the foundation Rust tests. The full foundation ownership denominator and identity gate remain open.
