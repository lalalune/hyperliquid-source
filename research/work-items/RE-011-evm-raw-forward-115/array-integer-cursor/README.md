# RE-011 #3922 Integer cursor and signed array byte conversion

evm-rpc Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 66f6394fbc925dad2bff40ed95441f1e784ab6aa.
Independent Rust in src/node115-raw-hex-decoder/src/item.rs.

## Reproduce

From repository root, Linux rustc 1.95.0 with existing Cargo.lock.
Only local synthetic Rust probes execute. Tool versions in offline.log.

    p=research/work-items/RE-011-evm-raw-forward-115/array-integer-cursor
    python3 "$p/check.py" >work/integer.log && cmp work/integer.log "$p/offline.log"
    python3 "$p/../array-item-slot/check.py" >work/item.log && cmp work/item.log "$p/../array-item-slot/offline.log"
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test

## Evidence

Change types: non-ui

Proof of change: Previously the numeric result was supplied. The probe now
passes original tokens through start, integer and number. At ELF VA 0x170582a
the item calls [0x1700040,0x17001c7). Zero before another digit selects tag 13
via [0x16ffc80,0x16ffce6), passing min(cursor+1,length) to 0x5c56920.
Missing or bad initial digit selects 5 or 13 via [0x17009c0,0x1700a07),
passing cursor unchanged to that same helper. Both constructors tail-call
0x5c54800 through 0x64e0b08. A bad digit has already advanced the cursor.

Runtime logs: offline.log includes all four FDEs and sampled route, payload
or error tag, and consumed length. Text file offsets equal VA minus 4096.
The overflow branch 0x1700121 reaches 0x5c51b90 before consuming the digit.
Both integer exits jump to [0x16ffcf0,0x1700032). At 0x16ffd69 negation
selects kind 2 only if the sign bit is set, including the minimum i64.
Otherwise the negative path constructs kind 0 via two double lanes with
.rodata at 0x451210 and 0x450170 (file offsets equal VAs) and sets bit 63.
Positive integers select kind 1.

## Implementation and comparison

Rust uses checked arithmetic and native conversion. Replay separately lifts
the threshold comparisons and reconstructs the packed SSE2 operations from
the two constants under default rounding. Tests include every byte after
five prefixes, signed boundaries, halfway rounding and the final digit near
u64 overflow. The current/peek distinction records constructor choice only.

Test results: Opt 0 and 3 passed 4751 cases each. Rejected advancing past
the extra zero or overflow digit and interpreting negative zero as a byte.
Four Cargo tests passed. Prior array-item-slot output reproduced exactly.
Repository make verify separately reported a digest mismatch for unrelated
src/evm-rpc/src/handlers.rs. No unrelated edits.

## Results and limitations

No normalization, compiled identity, window registration or gate requested.
Decimal and exponent exits stop before the marker, overflow before helper
entry. Native error allocation and position rendering remain unresolved.
Next follow 0x16ffdb9 through the fractional digit loop and exponent handoff.
