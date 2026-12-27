# RE-001: debug output of one entry of a client block's transaction list, 0x4d99670

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.
- The component is not proved (see Limits). Issue #3914.

**Result.** 0x4d99670..0x4d99a35 (965 bytes) equals the body that rustc 1.95.0 emits for `<&(ConsensusTxHash, Tx) as Debug>::fmt` of the
harness here: equal length, 875 bytes raw equal, the other 90 all inside the 23 relocation fields, equal unwind program, no exception table.

## What the body shows

- The function prints a tuple of two through a reference: "(", the 32-byte value at +0 through 0x4d99280, a separator, the second value, ")",
  in the compact and in the indented form.
- The second value at +32 is a pointer to a counted allocation. The code reads a pointer and a length from it, hashes the bytes with Keccak
  (`update` 0x5cda910, `finalize` 0x5cdad40, rate 136, 32 bytes of output) and writes the hash with the format string `{:?}` through 0x4e05de0,
  the debug formatter of the same hash type. So a transaction prints as its own hash.
- [RE-001-node115-result-debug-lists](../RE-001-node115-result-debug-lists/) shows that the table at 0x64a1910, which points here, is the entry
  formatter of the list `txs` of a client block, with 40 bytes per entry. This packet names the two fields of an entry: hash (32) and
  transaction (8).

## Operands

| Node address | Role | Basis |
| --- | --- | --- |
| 0x5cda910, 0x5cdad40 | tiny-keccak 2.0.2 `update`, `finalize` | equal bodies in the harness build |
| 0x1680500, 0x1686bd0 | `core::fmt::write`, `PadAdapter::write_str` | equal bodies |
| 0x4d99280 | debug of a reference to the hash | **by place**; our body has 289 bytes, the node's 296 |
| 0x4e05de0 | debug of the hash | **by place**; our body has 289 bytes, the node's 293 |
| 0x64df508 | `memcpy` | import |

The two hash formatters differ because the harness prints the inner 32 bytes through an opaque function. The node's own bodies are registered
as `ConsensusTxHash` in component l1-shared.

## Limits

- `Tx`, `H256`, `keccak` and `hash` are descriptive names. The type behind the pointer is modelled as `Arc<Vec<u8>>`; the body fixes the offsets of
  pointer and length, not the element type or that the count is an `Arc`.
- Component: registered as `l1-shared` because both hash formatters are. The function has no string or location of its own, and the client block
  that owns the list is registered under consensus.
- `HASHES` and `TX` in [src/lib.rs](src/lib.rs) are build devices: they give the hash formatters other callers, so they stay out of line.

## Source

[src/lib.rs](src/lib.rs) was written for this packet from the operands above. It calls the published crate tiny-keccak 2.0.2 (CC0-1.0) through its
public interface; no text of the crate is copied. `verify.py` comes from
[RE-001-node115-template-row-collects](../RE-001-node115-template-row-collects/).

```sh
python3 -B research/work-items/RE-001-node115-tx-hash-pair-debug/verify.py --controls
python3 -B tools/run_tests.py --only tests/test_tx_hash_pair_debug_115.py
```

[offline.log](offline.log) is the output of the first command: a replay of the stored body with corrupted copies as controls. The body comes from
one build. A second build (`verify.py --rebuild --controls`) has not been run: builds were on hold on this machine when the packet was finished.
