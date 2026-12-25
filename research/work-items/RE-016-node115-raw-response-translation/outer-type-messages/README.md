# RE-011 #3922 · Forwarded response type messages

EVM JSON-RPC, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d2f96c5f6901cf0f0038f17c9b354b3f3855628f. Offline static target
inspection and independent Rust execution only.

## Observations and reconstruction

Previously the outer collector exposed a kind and cursor. The new
Unexpected::type_message in src/node115-raw-response-translation/collect.rs
recovers four message bodies using the preceding expected-response
formatter. It preserves the distinction between an array opener at
the cursor and fully consumed literals. The caller can inspect this
diagnostic without changing the RPC error or allocating it on every poll.

ELF VA 0x17006b0 indexes 0x47dfc4 by byte minus 91. The sequence arm
writes 10, null writes 7 and boolean words 256 and 0 put the payload
in byte one. The formatter pointer loaded at 0x5c54bf8 resolves to
0x5c55110. Tag 7 selects the four bytes at 0x459f48 directly.
The other three cases here reach 0x5c4f380 via 0x64dfed0. Its signed
table at 0x945134 directs 10 to 0x5c4f607 and 0 to 0x5c4f397.
The latter uses 0x16896b0 and the backtick template at 0x436ea5.
The replay interprets the length bytes and 0xc0 argument markers
in these specific format strings. This interpretation is an inference.
Raw table entries, FDE hashes, selected instructions and data are in
offline.log. Sibling expected-response/check.py supplies the verified
expected argument and outer template references.

## Reproduce from root

Rust and Cargo 1.95.0, locked dependencies, default test and release
profiles. Python, Capstone and binutils versions appear in the log.

```sh
q=research/work-items/RE-016-node115-raw-response-translation/outer-type-messages
python3 -B "$q/check.py" >work/type-replay.log
diff -u "$q/offline.log" work/type-replay.log
cargo test --locked --offline --manifest-path src/node115-raw-response-translation/Cargo.toml
```

Four of four messages matched per profile. Four swapped and four shortened
comparisons differed per profile. Tests include incomplete and malformed
literals, an empty input, a valid object and unrepresented payloads.
All 29 debug tests passed. No existing live manifest pins found.

No compiled comparison, mask, registration or gate requested here.
The capture ends before position attachment at 0x17009a1. Strings
and numbers currently lose payloads at collection and return None.
Next trace the string payload formatting path through tag 5 before
changing that interface. Sink implementations and full ELF identity
remain outside this result.
