# RE-007 #3920 · Two upper vault lookups before house dispatch

The [#115 receiver analysis](../RE-007-i3920-ownership-decisions/README.md) assigns
this tag-52 operation to `vaults`. The selected vault is the receiver of
`0x44ad030`. The original analysis below follows the inlined clearinghouse guard.
The registered owner check now expects `vaults`. The measured code and relocations are unchanged.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7829b61835. The [closure](../RE-007-node115-dex-registry-closure/records.json)
contains two 777-byte FDEs referring to the same clearinghouse panic.
Does a common Rust lookup explain both state layouts and both callers?

## Evidence

Change types: non-ui

Proof of change: Two FDEs match 1,441/1,554 bytes
raw and all 1,426 bytes outside 32 four-byte RELAs. No raw function
matches. The [short](short.json) and [long](long.json) records preserve
raw differences, symbols, field offsets, destinations and body digests.
No other functions or acceptance gates receive credit.

Test results: Two fresh Rust 1.95.0 release builds agree. The verifier
checks both caller tables, both complete FDE extents and all 32 fields.
It rejects swapped layouts, 1,426 unmasked mutations, 32 masked redirects
and six substitutions of valid helper addresses from another build
of the lookup inside the same artifact. Five Rust tests exercise offsets,
a wrapped deque, a tree, extreme and last-byte misses, hits and empty houses.

Runtime logs: [Offline replay](offline.log). From this directory run
`python3 verify.py`, `cargo +1.95.0 test --offline --locked --manifest-path probe/Cargo.toml`
and `sha256sum -c MANIFEST.sha256`. Only the Rust projection runs.
The preparation pass checks absence of overlaps before insertion.
Replay requires one exact digest-bound registration for each interval.
When this packet landed, 0x54cb650 was already registered by
[the exact-copy packet](../RE-001-node115-exact-copy-registration/README.md)
with the same compiled body. That row stays, so only 0x54cb960 (777 bytes)
is newly registered here.

## Observations

| Layout | Table | Tag 52 arm | Direct call | FDE | House vector | Map | Raw equal |
| --- | --- | --- | --- | --- | --- | --- | ---: |
| Short | 0x92246c | 0x538f0ff | 0x538f171 | 0x54cb650..0x54cb959 | +0x7c0 | +0xa18 | 721 |
| Long | 0x9226b4 | 0x5399f1f | 0x5399f91 | 0x54cb960..0x54cbc69 | +0x1330 | +0x1588 | 720 |

Both dispatchers subtract 20 and index an array of signed displacements.
Each selected arm reaches the call without intervening branches. Each
caller compares the returned tag with 0x1a2. Inside each callee the
20-byte key at action +0x50 selects a value by tree comparison or a
call to 0x57f8ff0 followed by a length check and a wrapped index. A
miss copies the key into error 7 and releases up to two buffers. A hit
requires a nonempty house vector. The failure path uses error 0x156 and
clearinghouses.rs line 11, column 29. The success path passes the first
house and references at +0x80 and +0x670 through GOT 0x64e7998 to
0x44ad030. The offsets of these two references stay fixed as the map
and vector move by 0xb70.

## Interpretation and limits

The [probe](probe/src/main.rs) and verifier adapt the MIT
[vault lookup](../RE-007-node115-dex-registry-vault-lookup/) from ee38fbde8d.
A const generic varies the gap after the second reference. Names, field
types and the meaning of the vault operation are inferred. Its opaque
boundary supplies the calling convention only. The upper wrappers use
0x57f8ff0 and 0x5638e90 for search and action cleanup. Substituting
0x24cd450 or 0x2c9d6a0 would still pass a mask-only comparison. The
verifier checks the actual signed displacements, direct FDE starts,
GOT and PLT bindings, unwrap bytes, Debug table and source Location.
It does not establish equivalence of the callees, allocator, stdlib
or the complete state, error and action layouts.
