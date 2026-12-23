# RE-001 Daily and hourly file rotation

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus Foundation changes. This follows the [observer call](../RE-008-abci-step-observer-record-115/README.md) at `0x15488a3` through slot `0x64e0f80`. The [reconstruction](../../../src/node115-base/src/daily_liner.rs) connects the rotation decision and the [record writer](../RE-001-node115-foundation-record-writer/README.md). It accepts explicit UTC clock and random word providers.

## Target observations

* At `0x1546700` the initial date is read before registration. Either a leading or a trailing slash selects the panic at daily_liner.rs line 27. The [configured application directory](open/README.md) (the String at +24 of STATIC_CONFIG, cham_dir) and the borrowed stream name fill the two slots of the `{}/data/{}` template. The returned registration contains an owned name, a borrowed group and a byte at 40. Group `daily_liner` has length 11. After preparing the daily file the constructor copies the registered directory, reads a second timestamp and clears the optional hour tag at 168 and another byte at 170.
* At `0x1546570`, the date comes from offset zero of the incoming timestamp. Only tag 1 invokes the hour conversion. The pair of comparisons against offsets 169 and 152 returns None only if both match. The daily arm compares only offset 152. Inequality in either direction produces the new date, optional hour and owned path. The hour is unpadded, including midnight. The [date wrapper](../../../src/node115-base/src/liner_date.rs) formats a Chrono NaiveDate with the six bytes at `0x465bc9`.
* At `0x1546000` the hourly switch takes a new timestamp, prepares the hourly stream and disposes of the old writer before checking the daily path. Only a regular file with a successful metadata lookup and size zero reaches `0x1502b80`. This rechecks regularity, calls the imported unlink at `0x1502c0e` on the short path and suppresses a failed removal if the file has disappeared. A surviving failure is unwrapped at daily_liner.rs. The long-path conversion and cleanup error formatting remain outside byte equivalence.

## Registration

The [registration token](../../../src/node115-base/src/registration.rs) models the two constructors at `0x1560e30` and `0x1560ab0`. Both format a group and name separated by two colons under the lock at `0x64ffe60`. A tree insertion at `0x153a130` returns 1 for an existing entry. The strict arm panics. The other releases the lock before computing a suffix, retries once with an underscore and decimal u64 and marks the suffixed token. Drop at `0x1570bf0` reconstructs the actual key and calls `0x153aa70` to remove it. The Rust implementation uses a standard mutex with poison recovery. The one-byte target lock, its slow paths and the constructors' full code remain unmatched.

The suffix producer at `0x1564620` calls the [time and random name producer](../RE-012-generated-name-115/README.md), then **Debug formats the String**. Callback `0x155c700` reaches the [quote writer](../RE-012-snapshot-format-quoted-sink-115/README.md). The four initial words at `0x1564667` onward are the zero-key SipHash constants. The [streaming SipHash writer](../RE-001-node115-shortstring-intern-cid-key/README.md) receives the rendered bytes followed by a separate 0xff. The tail ORs in the length shifted left by 56, runs one compression round and three finalization rounds. The test vectors use independent SipHash-1-3 evaluation of those quoted inputs including the terminator. Supplying the name to the reconstructed hash directly yields 564 bytes against the 581-byte combined producer. The original TLS random state and its lifetime remain outside the adapter.

## Compiled evidence

[Exact compiler output](rebuilt.hex), [raw target bytes, relocation fields and bindings](records.json), [two offline replays and corruption checks](validation.txt). All new bodies have complete #115 FDE extents and rustc ET_REL function extents. Only four-byte relocation fields are masked. The proof checks all 67 relative jump entries, the String formatting table and its four target slots, 38 weekday and month labels, Chrono location tails and coordinates, constant-pool elements, direct calls, GOT slots and imports. Full build paths differ. The Rust implementation uses Chrono 0.4.38 under its upstream license.

| Scope | Starts | New bytes |
| --- | --- | ---: |
| Foundation rotation and date wrapper | 0x1546570, 0x150ce90 | 576 |
| Chrono DelayedFormat and timestamp display | 0x150e1d0, 0x156d7f0 | 14,713 |
| core decimal hour, drop glue and write_fmt | 0x150cf50, 0x150c540, 0x150c570, 0x150bab0 | 214 |
| alloc String write_char and Debug | 0x14fc980, 0x155c700 | 290 |

The hour newtype delegates to u8, so its decimal implementation is counted with the library. Twenty supporting comparisons are excluded from new credit. The separate-crate replay reproduces the 387-byte selection but uses a different register order in its 19-byte borrowed-string formatter. The ThinLTO replay reproduces that formatter and the date formatter but the selection measures 386 bytes. This is evidence across builds. The hourly switch measures 941 or 1,156 bytes against 883. The extra state byte at 170, optional disabled streams, caller-specific record encoding and whole-image identity remain open.

## Reproduction

Use the [locked time error builds](../RE-001-node115-foundation-time-errors/README.md) for two independent dependency directories. Run from the repository root on Linux x86-64 using Bash. The MIT replay sources include the production modules. Neither the probe executable nor the captured binary runs.

```bash
set -e
w=work/foundation-wave20-integrated
p=research/work-items/RE-001-node115-foundation-daily-liner
for build in a b; do
    d=$w/errors-$build/release/deps
    out=$w/daily-$build
    mkdir -p "$out"
    flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie
           -C codegen-units=16 --out-dir "$out" -L "dependency=$d"
           --extern "chrono=$(echo "$d"/libchrono-*.rlib)" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)")
    deps=(--extern "node115_daycount_date=$(echo "$d"/libnode115_daycount_date-*.rlib)"
          --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)")
    rustc +1.95.0 "${flags[@]}" "${deps[@]}" --crate-type=lib --crate-name dcore "$p/modules.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=lib --emit=obj --extern "dcore=$out/libdcore.rlib" "$p/caller.rs"
    rustc +1.95.0 "${flags[@]}" "${deps[@]}" --crate-name htprobe -C lto=thin -C save-temps "$p/main.rs"
    python3 "$p/verify.py" "$out" --controls
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test daily_liner
```

[Tests](../../../src/node115-base/tests/daily_liner.rs) cover leap day, midnight, late arrival, same hour on another date, append after reopening, empty and nonempty files, slash checks, registration collisions, release and hash vectors. Filesystem operations use a test-owned temporary directory.
