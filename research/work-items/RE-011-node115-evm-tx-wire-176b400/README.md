# RE-011 · #3918 · EVM transaction conversion at 0x176b400

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A, bx_kg44v4m7_agent-1. Base 35dc30435. This packet and the EVM shard
add one previously unregistered conversion. No acceptance gate changes.

## Observation

The complete ELF VA interval [0x176b400, 0x176b88e) has one .eh_frame FDE.
GOT slot 0x64e22c8 has a RELATIVE relocation to its start. The dispatch at
0x176b418 reads five signed relative offsets from 0x4813c0. For every entry
the Rust object's PC32 addend minus its byte index gives exactly the target
arm offset from the function start.

| Tag | Inferred payload | Entry VA |
| --- | --- | --- |
| 0 | Legacy | 0x176b428 |
| 1 | EIP-2930 | 0x176b7b3 |
| 2 | EIP-1559 | 0x176b62d |
| 3 | EIP-4844 | 0x176b6dc |
| 4 | EIP-7702 | 0x176b487 |

Only arm 4 computes an iterator end using a 136-byte stride and calls
0x1769260 at 0x176b52b. The result vector goes to output +0xa0. On unwind,
0x176b864 calls 0x176c000 on input +0x88. That helper loops over 48-byte
elements and releases nested 32-byte arrays, consistent with access-list
items and storage keys. The saved byte buffer is dropped via vtable +0x20.
The final two relocations bind to the _Unwind_Resume PLT entry and the
panic_in_cleanup GOT slot, checked through the import and panic message.
There are no other direct data references.

## Reconstruction and limits

The model uses the field schema of RE-011-alt-evm-decoders and adapts the MIT
Bytes layout from RE-011-node115-evm-block-node-176cc20. Four arms move
fields through unchanged. Destructuring the fifth before converting the
authorizations avoids a full payload copy. See RE-011-node115-evm-auth-list-wire-1769260
for independent identification of the authorization conversion and its narrowing
boundary. The signed path at 0x176a1f0 also uses that helper.

One relocation-qualified match, 1,148/1,166 raw bytes equal. All 1,146
bytes outside the five object RELA fields match. Each four-byte field has
a distinct symbol and destination. records.json retains raw differences,
the complete relocation map and table checks. wire.bin is the unmodified
rustc section. No target operand is inserted. Source controls change nonce
width and tag order. Comparator controls corrupt an opcode, call and table.

This verifies the dispatch and conversion body. Field names and original
Rust declarations remain inferred. The model uses layout substitutes,
a checked integer conversion and the standard allocator. No helper body,
allocator, dynamic vtable, unwind metadata or invalid enum input behavior
is claimed. The next question is how the signed path handles cached hashes.

## Evidence

Change types: non-ui

Test results: On Linux x86-64, run the following from the repository root
with Rust 1.95.0, GNU readelf and pyelftools 0.33. Four Rust tests pass.
Two independent object builds agree and all five controls are rejected.

```sh
p=research/work-items/RE-011-node115-evm-tx-wire-176b400
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/tx-target
python3 "$p/verify.py" --rebuild
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The previously uncovered FDE now reproduces from lib.rs.
[Comparison records](records.json) include both body hashes and all five arm offsets.

Runtime logs: [Offline tests, compiler options and comparison](offline.log).
Only the reconstruction was executed. The node was read statically.
