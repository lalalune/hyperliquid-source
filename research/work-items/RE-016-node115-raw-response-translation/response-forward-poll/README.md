# RE-011 #3922 Forwarded response completion in evm-rpc

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bb84d3134ab691e1b5bf8f2530b6a31eac42f4d5. Independent MIT Rust
in src/evm-rpc/src/forwarder.rs with a local locked dependency on
node115-raw-response-translation. Previously the two crates ended at a
standalone message constant and separate decoder outcomes, including
TrailingError22. finish_forward_body now joins them on complete UTF-8 bodies.

## Evidence

ELF VAs, raw bytes, FDE extents and versions in offline.log. Extends
RE-011-evm-raw-forward-115 and sibling response-result-selection. Decoder
0x1707010 sends non-object input via 0x1707681 and 0x1707628 to the
same sentinel store at 0x1707638 as EOF. Wrapper 0x1700bd0 skips its
tail check on that sentinel and writes the same word on error 22.
The call at 0x174ab57 tests this before inspecting the success payload.
Kind 2 at 0x174acd1 selects 29 bytes at 0x480c99 via 0x174c7b0.
The output tag and absent data pointer come from 0x174aced and 0x174acf6.
The low and high halves of 0x174ad19 give category 7 and signed -32000.
Other branches preserve the hash or translated remote error via 0x17023b0.

## Reproduce

From root with Python, Capstone, GNU readelf, Rust 1.95 and offline sources

    p=research/work-items/RE-016-node115-raw-response-translation/response-forward-poll
    python3 -B $p/check.py >/tmp/forward.log
    cmp /tmp/forward.log $p/offline.log
    cd src/evm-rpc
    cargo test --offline --locked
    cargo test --release --locked
    cargo clippy --locked --offline --all-targets -- -D warnings

23 tests passed per profile. tests.log records the four strict Clippy
failures in unchanged handlers.rs and transaction.rs. The static oracle
compared 5697 unique inputs with zero differences including every ASCII
prefix and suffix, corrupted/truncated replies and both error layouts.
The hash and peer payload projections use previous selection evidence.
Only rebuilt Rust ran. No claim for diagnostic logging, native allocation,
transport, unmodeled numeric lengths, ABI, compiled identity or gates.
Next trace the ready response into the outer method adapter.
