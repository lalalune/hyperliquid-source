# RE-008 · #3926 · Projection of one epoch (0x4dff980)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: does one Rust function explain the 56-byte row that the published execution state holds for each epoch? The
  [stake projection](../RE-012-node115-gossip-stake-projection/README.md) and the
  [signer lookup](../RE-008-i3926-consensus-rebuild-signer-lookup/README.md) describe what it computes, without compiled code.
- Claim status: observation for bytes, destinations and unwind records; inference for names and source shape. No gate is requested.

## Findings

The #115 FDE 0x4dff980..0x4dffb62 (482 bytes) is equal outside its 8 relocation fields (452 bytes raw equal), and equal in full
after S + A - P. Its unwind record and exception table are equal too.

| Step | Callee | Result |
|---|---|---|
| Weights by signer, for a chain and the stakes of the epoch | 0x4224b30 | `L1Map` |
| The same rows collected into a new map | 0x5b8bda0, 0x4dc0200 | first 32 bytes of the row |
| Active validators (+0x30) replaced by their signers | 0x451f060 | `BTreeSet` |
| The same signers collected into a new set | 0x5347960 | last 24 bytes of the row |

- **Both collections are built twice.** The second pass changes nothing here. It suggests a conversion of the key type, for
  example from a named address to a plain one, but no such step is left in the code.
- **Weights come first.** If the signer pass unwinds, the finished map is dropped (0x4de9020).

The match also fixes source shape:

- The lookup of the signers sits in a function of its own that was inlined. Written in place, it gives 486 bytes.
- The owning iterator of `L1Map` is a struct around its two forms. As a plain enum it gives 478 bytes.

## Limits

- Only this function is compared. Callees are bound by address. Iterating a `BTreeMap` with key and value in place of the
  set gives the same 482 bytes; the set is chosen because the registered callee 0x451f060 iterates one.
- `Stakes`, `Signers` and `weights` are stand-ins: only the offsets +0 and +0x30, the arguments and the results are used.
- `other` in [node/lib.rs](source/node/lib.rs) is scaffolding. #115 has other callers of these callees, the model needs one.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo and pyelftools. No registry, vendored crate, network or captured execution. Takes about 15 seconds.

```bash
P=research/work-items/RE-008-node115-c3926-epoch-signers
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands, and five
source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
