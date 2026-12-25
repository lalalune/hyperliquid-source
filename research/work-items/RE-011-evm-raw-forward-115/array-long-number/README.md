# RE-011 #3922 Long integer continuation in raw array items

evm-rpc Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1b34e798cecaa5e3c083767d522f479e75cdd005.
Independent src/node115-raw-hex-decoder/src/item/decimal.rs revision
74bdca4c67aeeb7fd4a83620ffb6fcda847ad36f2cf07a99990264abf9cb9d9f.

## Reproduce

From repository root with existing Cargo.lock, rustc 1.95.0, Linux x86-64.
Only synthetic Rust probes execute. See offline.log for versions and bytes.

    p=research/work-items/RE-011-evm-raw-forward-115/array-long-number
    for x in integer-cursor fraction-scale exponent-cursor long-number; do
        q="$p/../array-$x"
        python3 "$q/check.py" >work/long.log && cmp work/long.log "$q/offline.log" || exit 1
    done
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Formerly 18446744073709551616 stopped at offset 19 with
Integer::Overflow(1844674407370955161). read_number now continues through
offset 20 to invalid-value tag 3 with payload 4895412794951729152.
The original integer probe still checks the intermediate state.

Runtime logs: offline.log includes full ELF VA FDEs, relocations and calls.
From 0x170582a the reader at 0x1700040 calls through 0x64e1340 at 0x170012c.
At 0x5c51b90 the two-digit loop updates [rsi+40] after each digit,
checks signed count overflow at 0x5c51c11 and carries the skipped length
in r8d. The retained rcx is converted using SSE2 and multiplied via
0x64e1330 or forwarded to 0x5c515f0 (E/e) or 0x5c50e60 (point).
At 0x5c50ee0..0x5c50ef8 even a retained 1844674407370955161 can
accept a fractional digit through 5. Accepted digits reduce scale.
An overflowing digit sends the adjusted scale to 0x5c52460 via 0x64e1338.
Missing or invalid first fraction digits select current errors 5/13,
whereas infinite products select peek error 14.

Test results: 21993/21993 per opt 0 and 3 against a longest-prefix
projection using target table bytes, both signs, all suffix bytes at seven
positions and skipped runs through 312 digits. Missing scale and wrong
cursor controls rejected. All three prior logs reproduced. Four Cargo tests
passed. No captured execution, instruction masks or new compiled identity
claim. The catalogue already attributes 0x5c51b90 to vendored crates.
No registry or gate change. Huge panic paths, allocation, vtables and
whole-component identity remain open. Next resolve error position arguments.
