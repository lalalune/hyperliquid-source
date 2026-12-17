# RE-001 #3906 Foundation utilities — where do collector keys and trackers originate?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e96a56fa4d6bccf113abdb7a06f0bbaffc9b28f9. Previously the collector
accepted arbitrary ordered references and an opaque lookup callback.
The new safe Trackers::collect_keys adapter takes an ordered set and
projects only requested hits. The separate compile-only key_input.rs
reconstructs the producer across two external helper boundaries.

## Evidence

Change types: non-ui

Test results: Replay from repository root on Linux x86-64, Rust 1.95.0,
GNU binutils 2.42, Python 3.12.3 and Capstone 5.0.7.

```sh
d=research/work-items/RE-008-node115-latency-ema-projection
c=src/node115-latency-ema-projection
for q in collector-key-input collector-tree collector-last-row collector-wrapped-lookup; do
  python3 -B "$d/$q/check.py" | diff - "$d/$q/offline.log"
done
cargo test --locked --offline --manifest-path "$c/Cargo.toml"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
rustfmt --edition 2021 --check "$c/key_input.rs"
cargo clippy --locked --offline --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
python3 -B "$d/verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
```

Proof of change: [offline.log](offline.log) gives actual ELF VAs, FDE
bounds, bytes, versions, compiler flags and both builds. No E8/E9
reference in .text. Scanning RIP-relative FF15/FF25 finds the call
at 0x2e0a7f5 via 0x64e8718 (RELATIVE addend 0x5a71d90). Decoding from
0x2e098e0 confirms owner at loaded pointer +0x538 and input at rsp+0x1d0,
reused after another call. Other computed references remain open.

The producer initializes two iterator ends from root and height, supplies
zero length for a null root and otherwise reads input +16. It appends
owner +0x148 at offset 72. The 80-byte state goes to 0x4d55b50, which
copies it into the call to 0x5b80ea0. The collector calls 0x5138730 at
three sites and passes RAX to the two row closure sites. Iterator hash
matches existing node115-w20-sysroot-mono-5138730. Its return computes
node +8 +20 times index and a fixed node +232 value address. Together
these support a BTreeSet model, also compatible with unit-valued maps.
The original type name and value type remain unknown.

The second call passes the owner and 32-byte build output to 0x4e3dfb0.
That helper copies both halves and uses the first argument for storage.
The probe models the available 80-byte reused stack region as opaque
scratch. Its exact return type and size are unresolved. The owner prefix
and tracker layout are partial views. External declarations are never
linked or run. No captured code executed.

Runtime logs: [tests.log](tests.log) records 17 passing Rust tests.
The adapter test reverses insertion, repeats keys, skips absent records
and unrequested negative denominators, then adds one invalid request.
Six Python tests and parent self-test passed.

## Foundation registration candidate

Propose 0x5a71d90..0x5a71e1d only. Both independent object builds
produce 141 bytes SHA-256
`4dfd8fb2bb8e2840d6eeef7d5a2af3776f783e8629f31d8e26994a8b9fe4a7d1`.
133/141 raw equal. R_X86_64_PLT32 at +0x71 and +0x81 resolves to
0x4d55b50 and 0x4e3dfb0 respectively using destination minus next PC.
141/141 placed equal to target SHA-256
`9cbb57aae7bc74ecb4e00225028d1b3b3c4ca2129974a47feea3b608c47e1121`.
No other masks, code relocations or embedded data references. Both
wrong destinations and 141 individual byte mutations rejected. No
callee identity claim, duplicate iterator registration or gate request.
Next resolve what 0x4e3dfb0 retains from the supplied rows.
