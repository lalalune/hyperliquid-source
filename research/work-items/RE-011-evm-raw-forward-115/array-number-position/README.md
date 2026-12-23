# RE-011 #3922 Numeric syntax error positions and record fields

evm-rpc Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cc9e9b0ad0e1e28a95f7d25cc33921cb34c4ce94.
Independent src/node115-raw-hex-decoder/src/item/decimal.rs revision
e7b911e6b3842814d5e48c90d576c79ec3b04fdd5584b1c094f114018fd55a3d.

## Reproduce

Linux x86-64 repository root, existing Cargo.lock and rustc 1.95.0.
Only synthetic probes execute. Tool versions and exact FDE bytes in offline.log.

    p=research/work-items/RE-011-evm-raw-forward-115/array-number-position
    for x in integer-cursor fraction-scale exponent-cursor long-number number-position; do
        q="$p/../array-$x"
        python3 "$q/check.py" >work/position.log && cmp work/position.log "$q/offline.log" || exit 1
    done
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Integer and Decimal used opposite error variant conventions.
The base forwarded like names and lacked a position writer. before.log is
the first assertion with the new writer and original like-name mapping
(reproduce by swapping only the two Decimal return variants on integer
errors in read_number). Input 01] stopped at 1 and produced column 1.
The corrected mapping reports column 2 at unchanged cursor 1.

Runtime logs: offline.log resolves ELF VA 0x170009b and 0x16fff95 to
0x16ffc80 (leading zero or bad fraction, clamp cursor+1 to length).
0x1700183 and 0x170061d reach 0x17009c0 (initial digit and exponent
errors, cursor unchanged). Long forms use 0x5c50df0 and 0x5c52670.
Each calls 0x5c56920 then jumps through 0x64e0b08 to 0x5c54800.
The latter requests 40 bytes via 0x64df480 and copies a 24-byte variant
and the two position words. Syntax tags occupy the first word. The Rust
projection preserves caller sentinels in inactive bytes 8..24 where target
stack contents are unspecified.

At 0x5c56944 and 0x5c56986 the needle is LF. Double indirection through
0x64eb010/18 and 0x64fdc08/00 initially selects 0x47562d0 and 0x4756570.
The fallback loops at 0x4756390 and 0x47569fc search backward and count
matches respectively. Inferred line is one plus LF count through the last
LF and column is byte distance from the following byte. CPU dispatch
can instead select 0x4756330/0x47565d0. Those vector paths remain open.

Test results: 10934/10934 per opt 0 and 3 against prefix search/count
and little-endian record projection. Includes all nondigits in four
positions, CR/LF, multibyte prefixes, EOF, range errors, 255 and tag,
line and column corruption. Four prior logs reproduced and four Cargo
tests passed. Target-to-target complete FDE pairs have 76/102 and 53/71
raw equal bytes. All differences lie in the seven and five disp32 fields
listed in offline.log. Only cleanup destinations differ (0x1704680 vs
0x5c537a0). A mutation outside the mask fails. No compiled Rust identity,
allocator, unwind or vtable equivalence claimed. No registry or gate
request. Next compare cleanup destinations and variant drop behavior.
