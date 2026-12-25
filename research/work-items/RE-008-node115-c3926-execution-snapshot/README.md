# RE-008 · #3926 · Snapshot of the execution state (0x2af6580)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what builds the 176-byte result that 0x2af7150 (node/src/consensus/execution_state.rs) publishes? The
  [projection packet](../RE-008-node115-execution-projection/README.md) left this producer open.
- Claim status: observation for bytes, destinations and unwind records; inference for names and source shape. No gate is requested.

## Findings

The #115 FDE 0x2af6580..0x2af714c (3,020 bytes) is equal outside its 29 relocation fields (2,906 bytes raw equal), and equal
in full after S + A - P. Its unwind record and exception table are equal too.

| Result | Content | Source in the state |
|---|---|---|
| +0x00 | Removed sets by round, newest first, down to the first limit | `L1Map` +0xed8 |
| +0x18 | Epochs by round, newest first, down to the second limit, each through 0x4dff980. Epochs without stakes are left out | `L1Map` +0xdd0 |
| +0x30 | With a peer: one word for each row and that peer (0x2cfb470), collected again (0x2cfd5b0) | `L1Map` +0xe38 |
| +0x50 | Current validators, by 0x24b7700 | |
| +0x90 | Round | +0x30 |
| +0x98 | Copy of the current set | +0xf08 |

- **The two limits are optional and exclusive.** A history stops at the first round that is not greater than its limit. The
  caller keeps the newest rounds of the last result, so each result holds only what is new. Without limits all is copied.
- **An epoch without stakes does not end the history**; the loop goes on to older ones.

The match also fixes source shape. Each of these changes the function:

- `removed` binds its round by value, and the signers are borrowed once before the loops.
- A step lies between the two collections of the peers and leaves no code: `map` and `filter` that change nothing both match.
- The peers are computed in a closure (`Option::map`). As `if let` the function has 3,019 bytes.
- The borrowed iterator of `L1Map` is a struct around its two forms, like the owning one.
- The result is stored in the order round, removed, epochs, current, peers, view, taken as the order of declaration.

## Limits

- Only this function is compared. Callees are bound by address. `near` and `view` are stand-ins for the closure in
  0x2cfb470 and for 0x24b7700; the meaning of the word per peer is not established.
- `State` names only the fields used here. Names are inferred.
- The unit layout is part of the model: this function, the hybrid map and the tree code are in three codegen units.
  [bulk.rs](source/exec/bulk.rs) and the functions marked as scaffolding in [exec/lib.rs](source/exec/lib.rs) only steer
  that. #115 has other callers of the same callees.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo and pyelftools. No registry, vendored crate, network or captured execution. Takes about 20 seconds.

```bash
P=research/work-items/RE-008-node115-c3926-execution-snapshot
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands, and five
source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
