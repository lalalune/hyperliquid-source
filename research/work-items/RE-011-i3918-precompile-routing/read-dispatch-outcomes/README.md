# RE-011 #3918 read dispatch outcomes

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5f654c077e40aeffc077e73d88bd349e59e6fe55.
Question: how does a read miss differ from a disabled read and how is
the existing block-number result reached from a full address?

## Reproduce

Run from repository root with Linux x86-64 and versions in offline.log.
The script includes all flags, runs the sibling placement replay, extracts
target keys, and links the offline harness against both local builds.
Uses src/evm/Cargo.lock unchanged. Only the reconstructed Rust executes.

```sh
d=research/work-items/RE-011-i3918-precompile-routing/read-dispatch-outcomes
bash "$d/replay.sh" >/tmp/read.log && diff -u "$d/offline.log" /tmp/read.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: baseline cargo test --offline --locked --manifest-path src/evm/Cargo.toml --target-dir /tmp/evmtest passed 9 tests. Replay passes 11 in each profile.
Proof of change: src/evm/src/precompiles.rs previously exposed the suffixes and standalone callback. dispatch_read_precompile now checks the full key, intercepts disabled hits and invokes the block callback or forwards to the supplied state reader.
Runtime logs: offline.log retains static instruction slices and Rust comparison results.

ELF VAs, exclusive bounds. See ../dispatcher-placement for the full
0x38be030..0x38be494 comparison and the callback FDEs. The miss at
0x38be23c clears eax before the tag store. A disabled match at 0x38be438
stores zero and 0x8000000000000001 in the nested result then sets outer
tag 1, consistent with the callback gas failure at 0x38e3b70. An enabled
hit at 0x38be455 passes the nested output slot, context, slice and gas to
the entry+24 pointer. Entry 10 at 0x646e620 resolves through 0x646e638
to 0x38e3b40..0x38e3ced. The length guard admits 2000, preflight costs
1000 + 33*n, the word ends in bswap(height), and the final inclusive
gas comparison uses 2056 + 33*n. These are semantic interpretations.

## Implementation and comparison

oracle.rs reads the 21 address keys from the authenticated table at file
offset 0x646c4e0. Each profile checks 131072 suffix/set combinations,
3024 high-prefix single-bit corruptions, and 10010 gas boundary cases
including length 2001 with maximal gas. The gas oracle uses the observed
immediates and a fixed asymmetric height. Integration tests also cover
a disabled unknown and callback error propagation. No mismatch observed.

## Results and limitations

Only the sibling comparison candidate has a compiled identity result.
The new API models logical results. No new window, masks, native ABI,
allocator, state acquisition, runtime differential or gate claim. The
other 20 callback bodies remain external. Next trace the 0x0808 callback
at 0x38e35f0 through input decode and its state access.
