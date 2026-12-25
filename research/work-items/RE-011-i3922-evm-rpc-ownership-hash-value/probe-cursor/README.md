# RE-011 #3922 hash array probe and closing cursor

Component evm-rpc, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 3dcbfd73015ed830069f4b1e7138c68673c82d77. MIT Rust in
src/evm-rpc/src/handlers.rs and tests/block_number_siblings_115.rs.

## Evidence

Change types: non-ui

Proof of change: Before, a final 256 after 32 bytes produced -32602.
For the four single-hash routes bound by the sibling single-hash-arrays
replay, the successful prefix now reaches the backend in this case.
The separate storage content reader keeps its original strict width.

Original ELF VAs in target.log. At 0x1dbe799 sequence lookahead accepts
comma and writes the cursor (+0x28). At 0x2694568 a valid byte takes
0x26945f2 (length 33). An error instead falls into disposal and the
prefix copy at 0x26945c3. A numeric token advances the cursor at
0x1d763a5 and for further digits at 0x1d76424 before byte classification.
The nonnumeric edge at 0x1df1556 goes to 0x1d76fd0. The relative table
at 0x5cf158 selects f/n/t paths advancing 5/4/4. Quote consumes one,
then slot 0x64e08f8 resolves to 0x5c56b60 which advances past the
closing quote at 0x5c56cac or 0x5c56ced (reader +0x18, field +0x10).
Array and map entries 0x1d77256 and 0x1d7724d set error descriptors
without advancing. Error positioning via 0x2cf8390 and 0x1d77b20
reads the position by value.

The close at 0x298e2b1 skips JSON whitespace and consumes ] with a
zero result at 0x1d77da9. A remaining opener or comma before another
value gives code 0x16 at 0x1d77dce. A successful collector then takes
the close error at 0x298e2c3. Thus for parsed JSON a single non-byte
scalar can be ignored, while containers and further elements fail.
This is inferred from normal control flow. See also the sibling family
RE-011-i3922-evm-rpc-ownership-hash-close-priority for error ownership.

Test results: tests.log records the failing base case and both profiles.
The new matrix checks 128 responses (16 tails, 4 methods, 2 forms).
Runtime logs: target.log and tests.log are offline excerpts. No target execution.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and rustc 1.95.0. For before apply only the test change to base
and add --test block_number_siblings_115 hash_array_probe_cursor to dev.

~~~sh
q=research/work-items/RE-011-i3922-evm-rpc-ownership-hash-value/probe-cursor
python3 -B "$q/replay.py" | diff - "$q/target.log"
for mode in dev release; do
    cargo test --offline --locked --manifest-path src/evm-rpc/Cargo.toml --profile "$mode"
done
~~~

## Limits

FDE hashes and selected instructions with 21 prior and 9 new mutation
controls. No masks or compiled identity, registration or gate claim.
Extreme number parser limits, malformed JSON, error strings and exception
closure remain open. Next check paired hash request polls.
