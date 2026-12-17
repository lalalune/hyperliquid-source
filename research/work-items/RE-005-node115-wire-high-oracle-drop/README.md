# RE-005 · Reference oracle update entry

Issue #3912, action-wire. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Addresses are ELF virtual addresses.

## Registration decision

The check against main at fe3cb2e3e6 found an existing registration,
`node115-xcopy-57a88f0` in `exact-copies.json`, introduced by 166a594cb0.
Its inherited label says “Deserialize for PerpCoin”. The linked symbol,
two deallocation sites and the caller's error paths identify drop glue
for the whole pair. This independently compiled probe adds **zero
registered bytes**. It leaves the existing copy and all other shards
unchanged. Its classification here is rust-core cleanup for an action type.

## Identifying the entry

The buffered sequence reader at 0x57b58f0 calls 0x57a88f0 at both
0x57b5d4f and 0x57b5d70. Its earlier call at 0x57b5b52 reaches the
value decoder at 0x56cd280. The LEA at 0x56cd3ac selects the slice at
0x64af8d8, whose relocated pointer and length identify
`struct UnvalidatedReferenceOracleConfigChange with 5 elements`.
The LEA at 0x56cd500 selects the five slices at 0x64a7be8. Their names
are `m`, `n`, `r`, `k` and `c` in order. The verifier reads each
RELATIVE addend, length and string and checks both incoming cleanup calls.

The decoder's `vote_global.rs` has two maps with this value under
`SetReferenceOracleConfig`. The string cleanup at entry offset 0 fits the
`Unvalidated<PerpCoin>` key in the `o` map. The numeric key of the `s` map
would have no such cleanup. The probe checks the 72-byte pair and the
offsets of the key and optional decimal at compile time. The key name is
inferred from the model. The destructor alone cannot identify a string
newtype or establish how the oracle setting is applied.

## Comparison

The interval [0x57a88f0, 0x57a8925) spans the complete FDE and the complete
linked Rust symbol. The first call at +18 releases the key allocation if
its capacity is nonzero. After the optional decimal checks, the tail jump
at +45 releases the second allocation. The four-byte fields at +20 and
+47 are GOTPCREL with addend -4. The verifier checks the indirect call and
jump instructions, each resolved GOT slot, its RELATIVE binding and the
allocator code. Both target operands select 0x64df4a0, bound to
`_rjem_sdallocx` at 0x635de30. Kind evidence on the stripped target
comes from instruction forms and dynamic relocation records.

The independent body passes the relocation checks. 47/53 bytes
match raw, 45/45 outside the two operands. CFI and LSDA agree.
`bodies.bin` contains the unmodified linked bytes. No credit for the
reader, value decoder, string tables, allocator or transitive helpers.
The action-wire identity gate remains open.

## Offline replay

Use Linux x86-64, Python 3.12 with pyelftools 0.33, GCC 13 and Rust
1.95.0 (59807616e 2026-04-14). The verifier reuses the [ELF reader and
Cargo staging](../RE-005-node115-wire-high-vote-drop/README.md) and
links twice with separate empty Cargo homes and output directories.
The Rust 2021 release build uses opt-level 3, ThinLTO, 16 units,
overflow checks and tikv-jemallocator 0.6.0 with stats and profiling.

```sh
p=research/work-items/RE-005-node115-wire-high-oracle-drop
python3 "$p/verify.py"
python3 -m unittest -v tests.test_wire_high_oracle_drop_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier changes two field loads and each displacement separately
in both images. Tests also change the extent, kind, symbol and each
of the six string pointers. The source inputs stay unchanged.
