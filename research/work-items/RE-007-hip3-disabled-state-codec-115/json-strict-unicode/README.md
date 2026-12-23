# RE-010 #3920 HIP-3 disabled-state strict Unicode key decoding

dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7fa81b4b9f338ea2d64b24c80d986073f933c061 with accompanying
lib.rs and tests/unicode.rs. Change types: non-ui.

## Reproduce

From root with Python 3.12, Capstone 5.0.7 and Rust 1.95.0

    c=src/node115-hip3-disabled-state-codec
    w=research/work-items/RE-007-hip3-disabled-state-codec-115
    p=$w/json-strict-unicode
    cargo test --offline --locked --manifest-path $c/Cargo.toml
    cargo clippy --offline --locked --manifest-path $c/Cargo.toml -- -D warnings
    rustfmt --edition 2021 --check $c/src/lib.rs $c/tests/unicode.rs $p/probe.rs
    python3 $p/replay.py | cmp - $p/offline.txt
    for t in json-key-escapes json-key-position json-result-callback; do python3 $w/$t/replay.py; done

## Evidence and implementation

Runtime logs: offline.txt includes the sibling hex replay, target table
bytes and complete ELF VA FDE disassembly. From the object key calls in
../json-key-escapes, 0x5c56ba2 sets esi to 1 before 0x5c55f50.
The u arm forwards sil at 0x5c560f6 and jumps to 0x5c56110..0x5c565f6
(exclusive end). Strict mode rejects a low first unit or non-low second
with 20. A high unit requires backslash then u. Missing bytes yield 4.
Wrong bytes advance by one or two total at 0x5c564f1/0x5c56500 before
23. At 0x5c56435 the two biased 16-bit values combine with shift 10
and plane offset 65536.

Proof of change: previously the caller had to implement Unicode with
a str suffix, unable to report partial UTF-8 consumption. The shared
scanner now tracks bytes and retains the original callback API.
read_json_key_utf8 uses Rust scalar conversion and decode_utf16.
The separate static oracle extracts target comparisons and signed tables
and uses Python UTF-8 encoding for the inferred scalar.

## Results and limitations

Test results: 17 tests, formatting, Clippy and three earlier replays passed.
Two identical logs. Each opt 0 and 3 probe matched 132121 cases on
cursor, tag or diagnostic including location. Four escaped names, every
first unit, every second after D800, 1024 mirrored valid pairs and 21
short or malformed inputs. Changing the low threshold, mismatch consumption
and pair shift broke 2, 1029 and 1023 cases respectively. Shared verify
on the starting tree stopped at the unrelated perp_trade_limits.rs pin.
No captured execution, masks, ABI or compiled identity claim. Existing
vendor coverage includes the helpers. No registration or gate requested.
Invalid UTF-8 documents, allocation behavior and non-strict mode excluded.
Next trace the disabled-state value consumer after the key colon.
