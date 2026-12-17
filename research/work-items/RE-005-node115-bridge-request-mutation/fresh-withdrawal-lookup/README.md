# RE-005 #3917 bridge lookup after fresh withdrawal insertion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 812744d38e646330bf01a36fb064e6b25d90a565.

## Reproduce

From the repository root on Linux x86-64 with the tool versions in offline.log,
use the packet directory as p. Only reconstructed Rust runs.

```sh
python3 "$p/replay.py"
cargo test --locked --offline --manifest-path src/bridge/Cargo.toml
cargo test --locked --offline --release --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Runtime logs: offline.log contains the original ELF VAs, bytes, selected
  decoded ranges, readelf FDEs and static checks followed by both test runs.
  The .text file offset is VA minus 0x1000. No captured execution.
- Test results: Both profiles passed with the existing src/bridge/Cargo.lock.
  No independent reproducible-build or compiled identity comparison, masks,
  window registration or gate requested.
- Proof of change: Previously the eight integration tests covered insertion
  and early errors separately. src/bridge/src/state.rs joins them through
  the read-only lookup. src/bridge/tests/withdrawal_lookup.rs adds two tests
  covering a fresh insertion, 88 individual byte changes, state preservation,
  helper payload tagging and error precedence on an empty map.

## Observations

The parent packet identifies owner+0x98 from insertion. The same field feeds
0x455a430 at 0x44d7d1f in the bridge2.rs FDE containing the 0x44d7e3b
location xref. The replay follows register and stack moves along the
0x1a2 flat hit path, assigning input bytes 0..87 and helper result bytes
256..367. The outer search key at rsp+16 duplicates the initialized
28 bytes at rsp+56. Both contain input[32..40] then [48..68].
The wrapped index selects a 104-byte row. The descriptor at row+72
equals key size 32 plus the five leading value words from insertion.
The 104-byte stride here is independent of the deposit ring at owner+0x160.

At 0x44d7c9c the flat nested search receives rsp+240 containing
input[40..48] and [68..88]. The singleton path scales the row index
by 3 then 32. Both flat searches compare 20 bytes at +8 via the
memcmp relocation 0x64dfb50, then the unsigned word at +0 on equality.
The outer miss, index bound failure and nested miss converge on
0x44d7d90 (word 0x94). Tree dispatches to 0x35be450 and 0x35be980 are
visible but their internals are outside this proof.

On a hit, 0x44d7daa prepares owner+0xb8, the outer key, original first
32 bytes, and tag 1 followed by helper bytes [2..34] for 0x3f0eb10.
The replay rejects changes to three input offsets, descriptor offset,
comparison length, miss word and payload tag.

## Inference and limits

The Rust names follow the parent packet's logical key and singleton
request. The owned map abstracts valid outer storage. Only fresh singleton
nested values are represented. No native allocator, tree equivalence,
signature validity or rollback claim. Next establish the return contract
of 0x3f0eb10 and the two subsequent calls under its tag-1 branch.
