# RE-011 #3922 • forwarded object collection before alternative selection

Base 3085830cffcfe7bb6c73d55e7f4af0d5219b809a had separate member and
scalar readers. The new src/node115-raw-response-translation/collect.rs
connects them and admits recursive object values.
Component evm-rpc. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Reproduce

From repository root with logged Python, Capstone and Rust versions.
Only rebuilt code runs. No captured executable or network access.

```sh
s=src/node115-raw-response-translation
python3 -uB research/work-items/RE-016-node115-raw-response-translation/response-object-collector/check.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
sha256sum artifacts/node/115/hl-node $s/{lib.rs,member.rs,value.rs,collect.rs,Cargo.lock}
```

## Evidence

Change types: non-ui

Proof of change: The indexed outer ELF function at VA 0x1707010 calls
0x17053a0 at 0x170715b. No more keys branches at 0x1707170 to the
0x1751380 call with the vector, before consuming the outer brace.
The other loop at 0x17066bd uses the same lookahead. Both scan keys via
slot 0x64e08f8 (binding in sibling response-value-scalars), require colon,
call 0x17061f0 and exclude tag 22 before append. Shifts at 0x1707118 and
0x1706677 scale the old length by 64. Four 16-byte stores copy each
key/value pair, then length increases. No comparison of keys intervenes.
Rust keeps a Vec of pairs, including duplicates and byte ownership.

Nested exhaustion at 0x17066d8 takes 0x1706c86, builds tag 21, restores
depth and calls 0x1700a10. On the already observed closing brace the
store at 0x1700a96 consumes it. Wrapper +73 starts at 128. Outer and
inner entry decrement before consuming the opener. Either inner map
or array reaching zero branches to code 24 at 0x1706dbb.

Runtime logs: offline.log records indexed FDE hashes, focused raw bytes,
build commands and probe output. The oracle generates ordered row pairs
from three keys and six values with two whitespace choices and three
nesting configurations. It also exercises depths 1 through 127, truncation,
extra comma, bad separator and both rejected openers at depth 128.
The two sibling packets separately verify key and scalar paths.

Test results: 2,451 logical comparisons passed. Consuming the outer close
changes 2,071 results, replacing the map tag changes 1,620, changing the
depth code changes two and collapsing identical null rows changes six.
17 debug and 17 release tests and Clippy passed.

## Limits

No compiled comparison, masks, registry or gate proposal. Storage layout
is observed only. Successful allocation assumed. Stops report first
detection before unwind or close-error handling. Arrays below the depth
limit and number bodies remain open. The outer entries are input to
selection, not a decoded response. Next trace 0x1751380 on these rows.
