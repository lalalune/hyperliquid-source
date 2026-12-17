# RE-008 #3926 · consensus · part-consensus-15

How much storage does the nested verifier's variant-1 message request before writing?
Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and before-build revision `1ea8993f74015a72e62f4db038bac89fd5754044`.
After-build source is in the commit adding this packet. Independent Rust, no reference source.

## Observations

ELF VAs throughout. raw.txt records the five actual .eh_frame ranges, body hashes,
selected Capstone Intel disassembly with bytes and the comparison. The verifier
reads the signed PC-relative start and range at each indexed FDE, decodes the
whole span and checks direct branch boundaries. It follows only the selected
indirect table edge. At 0x5823ddf the counter starts at one. Entry 1 of the
signed displacement table at 0x935c44 leads to 0x5823f00. The call at 0x5823f0a
passes rsp+0x30 with the counter at offset 16 to 0x5966cd0. This adds 20 via
0x58223a0, processes offsets 32 through 64 by eights via 0x5822b90, then adds
32 via 0x5822370. Unsigned compares against 251 and 65536 and a high-half test
select increments 1, 3, 5 and 9. The largest possible sum is 98, excluding
overflow on this path. Result 8 takes the branch to 0x5823ea0. The count
goes to RDI for the call through 0x64df480 and into [rsp+0x18] afterward.

## Interpretation and change

This is the initial vector capacity for tag, signer, five words and hash.
The 29-byte digest prefix is outside this buffer. The original nested decision
packet excluded this pass. RE-008-node115-consensus-bincode-encode-byte-matches
already registers 0x5966cd0. No new compiler window or gate is claimed.
The crate's digest.rs now sizes before writing through node115-varint-buffer-writer.
The other path dependencies (stake predicate and certificate long sort) remain
unchanged. No signature, quorum, provider or digest-byte rule changes.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone
5.0.7, pyelftools 0.32. From repository root, make doctor and make verify
passed on the base. Replay the changed tree with

```sh
p=research/work-items/RE-008-node115-part-consensus-15-proof
s=src/node115-nested-certificate-decision
cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/c15build
python3 "$p/verify.py" > work/c15replay
diff -u "$p/raw.txt" work/c15replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.txt records the 28 passing tests including eight capacity cases in one
new test. For the before run, the same cargo build and rustc commands in
verify.py compiled probe.rs against the base crate before editing, output
work/c15before. On the same Cartesian input, counting rows where length and
capacity differ gave the following offline output (program, rows, unequal,
first length/capacity, last length/capacity).

```
work/c15before 32768 31168 58 84 98 168
work/c15build/capacity 32768 0 58 58 98 98
```

The replay compares both Rust fields against a static model using decoded
operands over eight boundary values per word. Flipping the low bit of the
first comparison immediate in memory and decoding again yields 15,961
disagreements (all tuples containing 250). No captured instructions run.
This checks successful lengths and capacities only. The model manually
interprets the branches. No allocator identity, failure ABI, relocation
equivalence, other variants or whole-function byte identity is established.
Next trace the allocation refusal branch at 0x58241b1.

## Preserved input for earlier replays

The original [src/node115-nested-certificate-decision/README.md](README.md-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.

## Preserved input for earlier replays

The original [src/node115-nested-certificate-decision/src/digest.rs](digest.rs-before.txt) is preserved byte for byte for the
1 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
