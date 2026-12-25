# RE-011 #3918 storage string rejection and byte fallback

Component evm. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 90b70f73050140740ae78e2f823fa097fc50a066. Static linked ELF VAs.
The new Rust example in src/node115-storage-value-decode/examples/string_result.rs
takes complete synthetic string payloads. Existing lock and dependencies unchanged.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
Rust 1.95.0. From repository root run

```sh
mkdir -p work/i3918
d=research/work-items/RE-001-node115-storage-value-decode
q=$d/string-visitor
c=src/node115-storage-value-decode
python3 "$q/replay.py" >work/i3918/checked
diff -u "$q/comparison.txt" work/i3918/checked
cargo +1.95.0 fmt --manifest-path "$c/Cargo.toml" -- --check
cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml"
cargo +1.95.0 test --offline --locked --release --manifest-path "$c/Cargo.toml"
cargo +1.95.0 clippy --offline --locked --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
```

## Evidence

Change types: non-ui
Test results: [focused checks](tests.txt) and [comparison](comparison.txt).
Proof of change: decode previously collapsed both rejections to InvalidValue.
For e18021 the example retains invalid sequence length 2 at index 0.
For f090 it reports an incomplete sequence at 0. Both fail the width check.
Runtime logs: [offline differential and controls](comparison.txt). Only owned
Rust executed. The prior storage-error-display replay is checked byte for byte.

At 0x315237d the UTF-8 check precedes the width branch. Valid strings
reach 0x431eef0 via 0x31524a6. Unexpected tag 5 at 0x431ef02 selects
0x5c4f590 via 0x945134. The string argument uses 0x5c4f100, which
delegates to str Debug. Expected dispatch through 0x452a050 and
0x6485b08+24 selects 0x43513c0 from the sibling word visitor packet.
The common sink at 0x3046740 constructs tag 6.

Invalid UTF-8 of width 32 succeeds. For other widths the reader calls
0x2f7fe90 at 0x31525cd but writes tag 7 and copies the saved UTF-8
error before passing the temporary to 0x30273d0. Disposal is inferred.
The display table at 0x944260 routes 7 to 0x5c3ef0f. The nested
callback checks byte +8 and takes the bad sequence length from +9
only when present. Both branches format the original valid-prefix size.

## Implementation and comparison

Two optimized PIE builds agree. In the string_payload section a PC32
reference at +0x7a selects the 19-byte Debug callback. Against the
complete FDE 0x5c4f100..0x5c4f113, 16 bytes agree raw and all 19
after applying GOTPCREL +15 addend -4 to slot 0x64df700. No masks.
Every one-bit control (one per byte) fails. Its relocated callee
0x1689750 agrees with all 942 bytes of the existing linked core placement.

The second callback is 130 versus 137 bytes at 0x5c3ed40. Rust loads
the writer pair once before branching. Both descriptors match exactly.
The u8 formatter and fmt::write symbol names agree. The index uses usize
while the existing placement is labelled u64. The validator placement is
labelled from_utf8_mut. Those symbol aliases remain unproved. No credit for
unequal extents. Replay checks the full placed bodies and prints both names.

## Results and limitations

98 payloads per profile agree with Python strict UTF-8, struct and
the extracted descriptors. JSON quoting is used only on the selected
compatible strings. Index, length and type mutations diverge.
The example skips construction and disposal of the unused length error.
Native allocation, ABI, unwind, the full visitor and whole component
identity remain open. No gate requested. Controller may cross-check the
19-byte callback against existing dependency coverage before any registration.
Next trace fixstr and variable header cursor effects through the outer wrapper.
