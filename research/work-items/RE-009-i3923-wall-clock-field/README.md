# RE-009 / #3923 — ABCI metadata wall clock field

RE-001-node115-abci-meta-rmp identified the final field of 0x51ae110.
This independent probe isolates its complete 114-byte callee at 0x520be60.
The registered caller passes the first timestamp at +40 to the formatter
at 0x5307510. It then advances the base by 52, puts it in rdx and calls
the outlined field at 0x51ae33f before checking the result discriminant.

Named mode writes the 15-byte wall_clock_time key via 0x57cf860.
Compact mode skips that write. On the common value path a local display
adapter occupies [rsp] and its reference occupies [rsp+8]. Passing a
reference to that reference reaches the same formatter as the first time.
The stand-in Display implementation only models the calling convention.
The formatter, timestamp representation and parent are outside the claim.

The shorter key control produces a second 114-byte function with the same
two callee symbols. It fails comparison at +26 alone (14 instead of 15).
The positive case matches 104 bytes directly and all 102 outside the three
compiler fields. The verifier checks the key in both objects, resolves all
three destinations, and rejects each one-byte mutation through comparison
or destination checks. No target code runs.

The offline build uses the probe workspace from RE-009-node115-abci-rmp-f64-serialize-field
and follows RE-005-i3912-data-wrapper. From the root with node115 and its
FDE index, Python 3.11+, Capstone and Rust 1.95.0 with x86_64-unknown-linux-gnu run

    python3 research/work-items/RE-009-i3923-wall-clock-field/verify.py
    PYTHONPATH=tests python3 -m unittest test_wall_clock_field_115
