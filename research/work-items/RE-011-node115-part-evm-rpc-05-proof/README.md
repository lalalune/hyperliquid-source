# RE-011 #3922 Non-object forwarded responses

Change types: non-ui

Linux AMD64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Tested against base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf with the
source hashes in offline.log. Boat reported a missing Git parent during
refresh. The assigned crate matched origin/main b7afab26968638c5f50e58fd5f8796fe725a398a.

## Proof of change

The wrapper calls 0x1707010 at 0x1700c1f. After whitespace and EOF,
0x1707092 compares with 123. The unequal branch reaches 0x1707681,
calling 0x17006b0. Its 775-byte FDE contains a relative dispatch table
reference to 0x47dfc4. The bracket arm writes tag 10 without advancing.
The brace arm is unreachable through this edge. The f/n/t arms move the
reader before each comparison. Missing bytes reach 0x17008d5 (5),
mismatches reach 0x1700923 (9), other invalid starters reach 0x1700988
(10). Thus a truncated fa stops at 2 and faX stops at 3. Completed
literals set words 0/256 or byte 7 and reach the diagnostic call at
0x17008ca even with a suffix. Quotes call the existing scanner through
0x64e08f8. Minus advances once before the number reader, digits enter
it directly. Successful numbers take a separate call at 0x170094a.

Inference: these are unexpected token classes for an object requirement.
collect.rs now continues member.rs's pre-helper stop using value.rs,
the string scanner and integer path. select.rs forwards the failure
before lib.rs trailing checks. The additional kind field preserves the
evm-rpc forwarder's wildcard match. The error-position dependency,
replica-response-json and zmij do not determine these token classes.
See the RE-016 raw-response-translation member, scalar and number packets
for previously reconstructed primitives.

Runtime logs: offline.log records direct FDE reads, complete linear
decoding lengths, selected CFG edges, relocations and Rust results.
The verifier derives literal suffixes and error immediates from the ELF.
It varies every non-brace starter and every literal suffix byte under
three whitespace prefixes, with EOF and selected string and number
fixtures. Scanner EOF and numeric lengths use prior behavior and manual
fixture expectations. Baseline 8463 mismatches, revised 0 of 8478.
Flipping one bit of the actual code-9 immediate after digest verification
and decoding it again causes 7650 mismatches.

## Replay from root

```sh
p=research/work-items/RE-011-node115-part-evm-rpc-05-proof
s=src/node115-raw-response-translation
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -Bu "$p/verify.py"
for opt in '' --release; do
  cargo +1.95.0 test -q --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/rpc05 $opt
done
cargo +1.95.0 clippy --offline --locked -j2 --all-targets --manifest-path "$s/Cargo.toml" --target-dir work/rpc05 -- -D warnings
rustfmt +1.95.0 --edition 2024 --check "$s/collect.rs" "$p/probe.rs"
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/evm-rpc/Cargo.toml --target-dir work/rpc05 --test forward_response
```

For the optional baseline, use the verifier's cargo build and rustc probe
commands with the pre-change crate and the same probe.rs, save the
executable as work/base05 and run the verifier on the revision with
--baseline. Only independently built Rust executes.

Test results: doctor and verify passed on base. Both profiles passed 28
tests each. Clippy and changed-file rustfmt passed. Crate-wide fmt
reported existing differences in untouched lib.rs at 338 and 370.
The forward_response suite passed. Diagnostic text, adjusted positions,
destruction, extreme scale limits and compiler identity remain open.
No masks, registered bytes or gate changes. The helper is a semantic
lead only. Next trace position adjustment at 0x173ed60.
