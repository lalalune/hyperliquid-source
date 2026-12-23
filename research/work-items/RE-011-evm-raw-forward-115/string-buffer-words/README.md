# RE-011 #3922 String visitor output and ownership

evm-rpc Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb3e3ac56edc191c33a162b1278ad4482faebab7. MIT source under
src/node115-raw-hex-decoder/src/{lib,buffer}.rs with unchanged Cargo.lock.

## Reproduce

From repository root, static ELF analysis and local Rust execution only.
Versions and raw instructions in offline.log.

    p=research/work-items/RE-011-evm-raw-forward-115/string-buffer-words
    python3 "$p/check.py" >work/string.log && cmp work/string.log "$p/offline.log"
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test
    python3 "$p/../decoder-result-writes/check.py" >work/slot.log && cmp work/slot.log "$p/../decoder-result-writes/offline.log"

## Evidence

Change types: non-ui

Proof of change: Previously decode_into stopped at three words. The caller at ELF VA 0x1702f17 enters FDE [0x16ef310,0x16ef446). Text file offset is VA minus 4096. Decoder GOT 0x64e1e50 returns the descriptor on stack +8. Overflow on negation detects the sentinel and selects formatting with original input and tag 5. Stores at 0x16ef410 and 0x16ef3d6 preserve output +16..32. Error address is a supplied label.

Runtime logs: offline.log covers the entire adapter. At 0x16ef34a unequal lengths lead to a 24-byte record containing data, capacity and one. Its address becomes the last output word. Equal zero uses pointer one and two zeros. Full nonempty retains the original pointer at +8 and sets the low bit at +24. See sibling adapter-dispatch for operation tables. Spare capacity is synthetic for this exact-sized decoder.

## Implementation and comparison

Test results: Rust opt 0 and 3 each matched 1542 strings against the #115 nibble table and 572 descriptor cases against the observed stores. Pointer equality checked before reducing addresses to parity. Wrong error tail and absent even tag distinguished. Four Cargo tests passed and the prior decoder slot log reproduced.

## Results and limitations

No machine byte comparison, masks, registration or gate. Projection assumes valid descriptors and successful allocations. No pointer use, actual record lifetime, formatting, unwind or transport claim. Next determine array growth and when spare capacity actually reaches the shared branch.
