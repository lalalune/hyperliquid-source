# RE-002 11389: revm ADDMOD of instruction table 0x649eea0 (partial, same-extent near miss)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency-tagged (`component: evm`, `dependency: vendored-crates`); no first-party credit.

## Result (partial)

The opcode-0x08 slot of instruction table `0x649eea0` (group C of
[signed-ops](../RE-002-node115-tokio-revm-signed-ops/)) names the 429-byte FDE `0x546b020`. Unmodified
revm-interpreter 41.0.0 `instructions::arithmetic::addmod` with ruint 1.20.0, compiled by rustc 1.95.0 for a
`Box<DummyHost>` table at 16 codegen units, has the same length and the same instruction sequence, with ruint
`add_mod` inlined into the handler. The two GOTPCREL call fields are `div_rem_by_ref` and
`div_rem_bits_plus_one`, the helpers that [RE-002-node115-tokio-ruint-add-mod](../RE-002-node115-tokio-ruint-add-mod/)
places at the node GOT slots this FDE calls (`0x64dfb80`, `0x64e6f50`).

It is **not** byte-identical: 401 of 429 bytes are raw-equal, 8 bytes are the two relocation fields and
20 unmasked bytes differ. All 20 are register numbers: the node keeps limbs 0 and 2 of the second operand in
`rdx`/`rax` where the build uses `rax`/`rdx`, and the zero-modulus path zeroes `esi` first instead of last
(instruction diff in `offline.log`). The window is registered as an `unmatched same-extent candidate`
in `research/byte-windows/dep-vendored-crates-p04-revm-addmod.json`.

## Controls (observations, all in offline.log)

- Host type (owned, borrowed, boxed DummyHost) at 2, 4, 16 and 32 codegen units gives the same 429-byte
  instruction sequence; 8 units give 439 bytes.
- ruint 1.19.0 and 1.20.1 give the same 429-byte sequence; 1.18.0 gives 455 and 1.21.1 gives 509 (1.21 adds a fast
  path and an out-of-line `add_mod_by_ref`). revm-interpreter 43.0.2 gives the same 429 bytes.
- ThinLTO (`lto = "thin"`, cargo bin), `-Cdebuginfo=1/2`, `-Cpanic=abort`, `-Copt-level=2` and
  `-Cllvm-args=-enable-misched=false` do not change the register assignment.
- A revm 41.0.0 `Context<BlockEnv, TxEnv, CfgEnv, &mut CacheDB<EmptyDB>>` table with the features
  `optional_block_gas_limit`, `optional_eip3607` and `optional_no_base_fee` (gas parameters at host+0x250, the
  offset node EXP `0x546a690` reads), and the same table with a `Database` implemented in another crate
  (`controls/context-probe/`), give the same ADDMOD.

## Not reproduced (unknowns)

- The cause of the register swap. The node vendors ruint (`z_vendor/ruint`); a local change that keeps the
  panic locations of 1.20.0 is one possibility, a different consumer crate graph another. Not established.
- EXP `0x546a690` (911 B, ruint `pow` inlined, reads host+0x250): these builds give 907 to 957 bytes.
- EXTCODECOPY `0x4f01dc0`, SSTORE `0x4f04400` and BLOCKHASH `0x4f04fc0` of the same table: the node loads a
  database pointer and calls it through the GOT (BLOCKHASH 89 of 100 instructions with `&mut CacheDB`), so the node
  host and database types are private. Not attempted further.

## Reproduce

Rust 1.95.0 with the offline crate cache, Python 3.11+.

```sh
p=research/work-items/RE-002-i11389-p04-revm-addmod-c
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/compare.py                       # checks records.json and bodies.bin against node 115
python3 -B $p/build.py "$TMPDIR/ab"            # rebuilds the compiled body
python3 -B $p/compare.py --write "$TMPDIR/ab"  # rewrites bodies.bin and records.json (they must not change)
python3 tools/run_tests.py --only tests/test_p04_revm_addmod_115.py
```

`controls/hcmp.py` and `controls/hdiff.py` (capstone) print the instruction counts and diffs quoted in
`offline.log`; each takes an object directory and node addresses.
