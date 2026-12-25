# RE-007 #3920 · Vault lookup before first clearinghouse dispatch

The [#115 receiver analysis](../RE-007-i3920-ownership-decisions/README.md) assigns
this tag-52 operation to `vaults`. The selected vault is the receiver of
`0x44ad030`. The original analysis below follows the inlined clearinghouse guard.
The registered owner check now expects `vaults`. The measured code and relocations are unchanged.

Component `dex-registry`, base `9ac7588692`, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. This closes one previously uncompared lower
[Location-referencing FDE](../RE-007-node115-dex-registry-closure/records.json).

## Evidence

In caller 0x28cd7a0 the table at 0x5fc024 selects 0x28cfb5d for
in-memory tag 52. The caller copies 104 bytes starting at request +8,
calls 0x2bef4a0 at 0x28cfbcf, and tests for 0x1a2. The wrapper searches
the map at state +0xa18 with the 20 bytes at action +0x50.

* A first word equal to the high bit selects the tree. Each node has
  keys at +0x7f0, count at +0x8ce and child pointers at +0x8d0.
  A match selects node +8 plus 0xb8 times the index. The comparison
  import is memcmp with length 20.
* Otherwise call 0x24cd450, reject a miss or index at least the length,
  add the head and wrap once at capacity. The row stride is 0xd0,
  with the value at +0x18. These projections agree with the
  [two storage layouts](../RE-010-node115-override-lookups/README.md).
* A miss returns tag 7 with the complete key at +2 and conditionally
  frees the buffers at action +0x20 and +0x38. This path precedes the
  first clearinghouse check. A hit copies the action before checking
  the length at state +0x7d0. Zero unwraps error 0x156. Otherwise
  the wrapper passes the matched value, owned action, and a context
  containing the first house and pointers to state +0x80 and +0x670
  via GOT 0x64e7998 to 0x44ad030. The inferred vault operation follows
  the [callee evidence](../RE-001-node115-vaults-behavior-gates/README.md).

## Comparison

The unlinked Rust symbol spans exactly 0x2bef4a0..0x2bef7a9. Two clean
builds gave 715/777 raw and 713/713 non-RELA bytes equal. All 16
four-byte operands are zero in the object. [Records](records.json)
preserve raw differences and every symbol, addend and destination.
The verifier checks direct starts, GOT and PLT links, the unwrap text,
the Debug vtable and the full clearinghouses.rs Location at line 11,
column 29. Each masked redirect fails the binding check. Flipping any
one of the remaining 713 bytes fails the comparator.

During reconstruction, a let-else lookup gave 779 bytes with the miss
block first. An explicit is_none test followed by unwrap gave the
observed ordering. Evaluating the house lookup in a separate statement
before moving the action produced 750 bytes. The final Rust expression
moves the action first. The original source spelling remains unknown.

The probe uses a projected error type and a consuming boundary for
modify. The latter does not implement the callee. This window covers
only the wrapper. There is no separate credit for the collections,
allocator, comparator, cleanup functions, or vault operation. The
identity gate stays false. The exact logical types of the context
fields and the full map helper implementation remain open.

## Reproduce

From the repository root with the cached locked dependencies run

```sh
d=research/work-items/RE-007-node115-dex-registry-vault-lookup
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/probe/Cargo.toml"
python3 -m unittest discover -s tests -p test_dex_registry_vault_lookup_115.py
```

[Offline log](offline.log) includes the pre-registration check with
`--prepare`, the post-registration replay and tests. The probe uses
release ThinLTO, 16 CGUs, overflow checks and Rust 1.95.0 with
`-C save-temps --remap-path-prefix=src=l1/src/dex_registry`.
The Rust tests exercise a wrapped deque and tree, a final-byte key
miss, absent first house and the layout. Static only, no target execution.
