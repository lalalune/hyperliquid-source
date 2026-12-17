# RE-011 #3918 HyperEVM position tuple admission

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 0a23f34dd8850acb9d64780012d8bbe697b3a2b8.

## Reproduce

From the repository root with the logged tools and cached locked dependencies

```sh
q=research/work-items/RE-011-i3918-precompile-routing/position-inputs
bash "$q/replay.sh" >work/position.log && diff -u "$q/offline.log" work/position.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log use the packet on the reference, retaining the first 12
and last 6 stdout lines. The mismatch assertion stops before release.

## Evidence

Change types: non-ui
Test results: 100248 input comparisons and 43 cargo tests per debug and release profile.
Proof of change: 66828 mismatches on the base, zero after. The empty tuple reached the provider on the base.
Runtime logs: before.log and offline.log include source hashes and offline Rust results. Only static analysis of the node.

The dispatcher-placement check verifies table relocations and target digest.
offline.log gives readelf FDEs and raw Capstone slices in ELF VAs (code
offset VA-4096, descriptor and mask offsets equal VA). The two entries
0x38e1060 and 0x38e41f0 reject length above 2000 or gas below
1000 + 33 times length. After 31 and 63 byte cutoffs both stage two
words at rsp+0x70. The first 12 bytes are checked in 4, 3 and 5 byte
groups. On the second word mask 0x454f90 selects bytes 0..6 and 15,
the scalar qword covers 7..14 and vector checks cover 16..27.
0800 also tests bytes 28 and 29. Its rotate at 0x38e12a7 and 0813's
bswap at 0x38e4403 convert the remaining two or four bytes. The calls
at 0x38e139a and 0x38e44d2 pass the user pointer and index to 0x38bebf0.

Padding failures call 0x38984a0 or 0x38988b0. Both write tag zero,
distinct from success 12. Short input sets tag one. Both failures
converge on the 13-byte message after error cleanup at 0x38f9750.
See RE-011-node115-evm-identity-batch-2 for the drop identification.

## Implementation and comparison

src/evm/src/system.rs validates the widths before widening into the
existing provider tuple. fork_state.rs already maps decoder errors.
The output-size negative fixture now supplies a valid tuple to reach
that check. check.rs takes widths and error bytes from the ELF and
compares dispatch results, payloads and invocation counts over all
single-byte mutations through the first trailing byte, short lengths,
maximal fields, 2000/2001 bytes and preflight minus one, equality and
maximum gas. Normal allocations assumed.

## Results and limitations

No compiled window, normalization or gate claimed. The provider is a probe.
Next trace the shared helper's group and market errors in captured state.
