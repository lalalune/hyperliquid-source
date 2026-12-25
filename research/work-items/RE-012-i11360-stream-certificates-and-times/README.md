# RE-012 #11360: long certificates and block times on a live stream

- Component ID: `node`, gossip stream (port 4001).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: what does #115 make of a stream block whose certificate has more signers than its short sort and its flat
  map hold, or whose time is not a valid one, and does the Rust reader do the same?
- Claim status: every result is an observation from interpreting #115 code. All signers and signatures are synthetic,
  and no signature is checked.
- Scope: the two inputs that the [live connection packet](../RE-012-i11360-live-connection-wire/README.md) left out of
  checklist item 2 of #11360. No socket is opened.

## What this adds to earlier packets

The [long sort](../RE-008-node115-certificate-long-sort/README.md) and
[time](../RE-001-node115-client-block-timestamp-admission/README.md) packets argue from the disassembly and run no
target code. The [certificate maps packet](../RE-012-i11360-client-certificate-maps/README.md) interprets at most four
rows, in `ClientBlocks` replies. Here the stream reader `0x4eff5f0` runs over the whole message, and the value that it
builds goes to the stream writer `0x5823480`.

`verify.py` extends the harness of the live connection packet, pinned by digest, with 34 functions
([fdes.tsv](fdes.tsv)): both long sorts, both tree builders, the tree iterators of the sizing pass and the writer, and
the text formatter.

## Certificates

36 blocks with 4 to 129 signature rows ([maps.tsv](maps.tsv), [vectors.tsv](vectors.tsv)), in quorum and timeout
certificates, in the optional certificate of a timeout, and in a commit proof. Every row has its own scalar and
signature.

1. The written certificate has one row for each signer, the last one on the wire, in order of the 20 bytes. This holds
   on both sides of 20 to 21 rows, where the sort changes, and with 21 and 66 rows of a single signer.
2. The map is a tree from 65 signers on (`0x4cc7770`, `0x4cdf3e0`), counted after repeated signers are dropped: 70 rows
   of 64 signers stay an array. The bytes do not show which one it was.
3. The budget is charged for every wire row, also for the dropped ones.

## Block times

| Input | Result |
| --- | --- |
| up to 999,999,999 ns at any second, up to 1,999,999,999 ns at second 59 of a minute | accepted, same bytes back |
| more nanoseconds than that | error text `invalid time secs=S nsecs=N` |
| seconds -8,334,601,228,800 to 8,210,266,876,799 | accepted |
| one second outside, or more | the same error text |

The text is that of the error with tag 17. It is written by the target's own formatter. The time costs 8 and 4 bytes
of budget, each before its number is read. The message is refused as a whole; a reader ends the stream then
([reader](../RE-012-node115-gossip-nv-reader/README.md)).

## Rust comparison

`src/node-runtime/tests/live_connection_wire_115.rs` now replays both vector files through `NvWireMessage` and the
structural `ReplayWire`: charge, unread bytes, error text and re-encoded bytes. All 79 rows agree. No difference was
found, so no code outside the test changes.

[controls.json](controls.json): five patches of the target, each changing between 2 and 74 rows.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-stream-certificates-and-times
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test live_connection_wire_115
```

Linux x86-64, Python 3.12 standard library, rustc 1.95.0. The self-test takes about two minutes.

## Limitations

- Allocation, release and copies are scripted, as in the live connection packet. Allocation failure and unwinding are
  not exercised.
- Trees with more than 129 signers are not covered.
- `ClientBlocks` replies call the same header reader and certificate readers, but were not run on these inputs.
- No progress gate changes and no byte window is registered.
