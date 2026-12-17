# RE-001 Calendar parser and hour extraction

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated foundation changes. This packet tests the calendar parser reached through slot `0x64e1258`, its three callees, and the extent of the adjacent hour and clock helpers.

## Parser and call graph

At `0x449204b` the caller loads an eleven-byte length. At `0x4492057` it loads the address `0x7d2749` containing `%Y%m%d-%H%M`. The indirect call at `0x449205e` reaches the parser through an ELF RELATIVE relocation. The parser consumes the entire input and returns a packed naive timestamp or an owned parse error. The success path passes offset zero to the calendar conversion. The tests use that observed format for a leap day, a nonexistent date, truncated input and trailing input, and check the recovered error kind.

| Complete target FDE | Rebuilt function | Raw equality |
| --- | --- | ---: |
| `0x1567800..0x1567990` | Integrated `parse_calendar_time` | 389 / 400 |
| `0x161ffc0..0x1620bda` | Chrono `parse_internal` with the callee selected by this wrapper | 2,896 / 3,098 |
| `0x1627e60..0x16284c7` | Chrono `Parsed::to_naive_datetime_with_offset` | 1,607 / 1,639 |
| `0x14cca60..0x14cca89` | anyhow `From<chrono::ParseError>` | 33 / 41 |

Every byte outside the recorded ET_REL relocation operands matches. All three parser calls resolve to the functions compared here. A second compiled `parse_internal` specialization has a different extent. The source call relocation determines which specialization to compare. The two Chrono bodies were previously registered. The new registry entries contribute the 400-byte first-party wrapper and the separate 41-byte dependency conversion. [Earlier ThinLTO Chrono evidence](../RE-002-node115-thinlto-std-vendor-census/README.md)

The 3,098-byte parser body has 65 relocated operands. Four references select portions of one 204-byte jump table. All 51 signed table entries reproduce the linked target words using the actual section-symbol relocations and their addends. Ten source Location records match the target file suffix, line and column. Of 51 call or callback operands, 45 reach matching full rebuilt bodies, two bind `bcmp` through a GLOB_DAT import, one binds the unwind PLT import, and three reach `0x635de30` through `0x64df4a0`. The source allocator symbol on those three calls is `_rjem_sdallocx`. Its native archive body is 154 bytes and the target FDE is 165 bytes. This bounds the remaining allocator discrepancy.

The 1,639-byte calendar conversion references six matching helper bodies, one matching literal and one Location with matching file suffix, line and column. The 41-byte error conversion reaches the matching construction helper at `0x14cc4f0`. Its other call reaches a backtrace function at `0x5c8afb0` whose rebuilt body is 306 bytes versus 412 in the target. These counts describe immediate operands. Nested transitive identity and original absolute build paths remain open.

## Hour and clock

The hour function at `0x1567ad0..0x1567b94` reads the u32 seconds field at +4. It rejects seconds at or above 921,600 during conversion to u8, and at or above 90,000 when validating the hour. The two unwraps refer to `base/src/time.rs:57:44` and `:57:54`. The second path formats the u8 into `hour out of range: {hour}`. The initial entry was 188 bytes versus 196. Lock integration produced 195 bytes. Both modified-time builds returned to 188 bytes. Numeric path integration gave 195 bytes. With the file reader both builds return to 188 bytes. Every other body here remains unchanged. The existing scalar tests cover both boundaries; the new calendar tests also exercise midnight and 23:59 with valid dates. No hour bytes are credited.

The six-byte clock thunk still resolves to Chrono at `0x1629690`. This link produces a 264-byte clock callee versus 261 in the target. The [original UTC packet](../RE-001-node115-foundation-utc-time/README.md) retains a 259-byte result from the normal release library. Both measured discrepancies remain visible.

## Replay

Use Linux x86-64 rustc 1.95.0 (LLVM 22.1.2) and Python 3.14. The comparison-only cdylib links the integrated crate with ThinLTO, overflow checks and tikv-jemallocator 0.6.0. This allocator is visible in the captured parser call graph and in prior dependency comparisons. The Rust and native allocator packages are pinned in the replay lock. The original complete node link profile remains unknown. Cargo's offline registry must contain the published allocator packages and their locked build dependencies.

```sh
packet=research/work-items/RE-001-node115-foundation-calendar-parse
for build in a b; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-calendar-parse/$build"
    cargo +1.95.0 rustc --manifest-path "$packet/Cargo.toml" --release --offline --locked -- --emit=obj,link -C save-temps
    python3 "$packet/verify.py" "$CARGO_TARGET_DIR/release/deps" --controls
done
```

The verifier authenticates the captured ELF, reads the post-ThinLTO objects and follows the actual source relocation symbols. Neither the captured node nor the comparison cdylib is executed. One-bit changes to the caller's format, the parser call target, a jump-table word and the hour guard are rejected beneath the full-image digest check. [Offline results](validation.txt) and [raw bodies, edges and masks](records.json) retain the comparison scope. [Rebuilt bytes](rebuilt.hex) come exclusively from compiler output.
