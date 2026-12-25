# RE-011 #3922 EVM RPC exponent cursor and overflow

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8b6b11872830548946b08cd14ddfc19644fe85ad returned an unread E/e.
src/node115-raw-hex-decoder/src/item/decimal.rs now resumes either
integer or fraction handoff through numeric conversion and error selection.

## Reproduce

From repository root on Linux x86-64, offline static reads and source-built
probes only. See offline.log for versions, complete readelf FDE ranges,
SHA-256 values, objdump Intel bytes, raw differing offsets, resolved fields
and sample outputs. Uses the sibling fraction and string-buffer replay helpers.

```sh
p=research/work-items/RE-011-evm-raw-forward-115/array-exponent-cursor
python3 "$p/check.py" >work/exponent.log && diff -u "$p/offline.log" work/exponent.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --locked --offline --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922
python3 "$p/../array-fraction-scale/check.py" >work/fraction.log
diff -u "$p/../array-fraction-scale/offline.log" work/fraction.log
```

## Evidence

ELF VAs 0x16ffd34 and 0x16ffe81 call 0x1700420. After discarded
fraction digits 0x5c524b5 calls 0x5c515f0. Comparing those two target
FDEs, 596/648 bytes equal raw, 592/592 outside fourteen four-byte
PC-relative fields. check.py lists every offset and checks both destinations.
The distinct error wrappers 0x17009c0 and 0x5c52670 both pass [rdi+40]
unchanged to 0x5c56920 and tail through 0x64e0b08. Panic location data
differ. No claim of identical unwind behavior or panic metadata.

0x170043c advances past the marker, 0x170046a past a sign. The first
candidate advances before validation at 0x1700487. EOF selects 5 and
invalid input 13. Later nondigits stay unread. At 0x17004c0 the cursor
advances before comparing against 214748364 and final digit 7. The
overflow tail at 0x1700671 resolves via 0x64e1348 to 0x5c525c0.
Its branch on inverted exponent sign OR zero magnitude drains digits
and returns signed zero (negative constant 0x459458), otherwise 14
immediately. The normal branch combines signed scales with saturation
at 0x1700531. The same power table handles positive multiplication,
infinity rejection and chunked division. These observations motivate
one shared Rust continuation. The caller supplies sign and retained scale.

## Results and limitations

12,070/12,070 projections per rustc opt 0 and 3 against arbitrary-precision
decimal prefix comparisons and target table values. Includes all candidate
bytes after signs, both parser routes, saturation, signed underflow and
overflow cursor differences. Draining an error and dropping the zero sign
both disagree. An extra difference at offset zero falls outside the mask.
Four Cargo tests passed and the fraction replay reproduced byte for byte.
This is a target-to-target comparison and static behavioral model. No
source byte registration, runtime claim or gate. Native error allocation,
panic paths and the integer overflow route remain open. Next trace the
long integer handoff from 0x1700040 through scale adjustment.
