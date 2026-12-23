# RE-011 #3922 · CacheDB basic and commit

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe code and checker are MIT. Dependencies keep their own licenses.
The checker reuses the frame and reference comparators of
RE-011-i3922-using-big-blocks and RE-011-i3922-evm-rpc-server-macro.
No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2). Only the locked fetch needs registry access. Use fresh paths.

```sh
set -e
p=research/work-items/RE-011-i3922-cache-db-commit-basic
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
for v in a1 b1 a2 b2; do bash "$p/build.sh" work/cd_$v ${v:0:1}; done
python3 -B "$p/check.py" work/cd_a1 work/cd_b1 work/cd_a2 work/cd_b2 >work/cd.log
cmp "$p/offline.log" work/cd.log
```

`--write` refreshes bodies.bin and records.json. `--register` upserts the
windows after an overlap check. Nothing built here is run, and neither is the
captured node.

## Result

| start | bytes | function | variant |
| --- | ---: | --- | --- |
| 0x294e890 | 1,776 | `CacheDB<&EvmDb>` `Database::basic` | a |
| 0x2950340 | 4,417 | `CacheDB<&EvmDb>` `DatabaseCommit::commit` | b |

Two functions, 6,193 bytes, equal to the target outside relocation fields, with
the same CIE, CFA program and LSDA rows. Both builds of each variant give the
same bytes. Neither is identical including its relocation fields.

The code is the published revm-database 41.0.0 with alloy-primitives, foldhash
and hashbrown from the lock. The probe only calls it.

## Observation

- `basic` calls 0x43c8f80, the account lookup matched in
  RE-011-node115-evm-identity-batch-8, on a miss. The bytes follow what that
  lookup does with its result. With an opaque declared lookup, `basic` keeps a
  test for the impossible error and copies the address. With a store crate whose
  lookup drops a table error and always returns `Ok`, the caller reads the tag as
  an option and passes the key by reference, as the target does. evmdb/ is that
  store. Its table functions are declared only.
- `commit` matches when the program also uses `insert_account_storage`. Without
  that second user of the storage map insert, the closest of the unit
  layouts had another register choice in the storage loop and 0x2d8 instead of
  0x2c8 bytes of stack. `replace_account_storage`, `insert_account_info`,
  `storage` and `commit_iter` as the second user did not match, each tried with
  two layouts only.
- The bytes also depend on how rustc groups code into codegen units. ballast/a.rs
  and ballast/b.rs are filler modules that only change this grouping. They also
  hold one more user of the default bytecode, which keeps the argument of its
  one-time initialiser. They are a compiler experiment. They are not evidence of
  any source in the node, and the node's real unit layout is not established.

## Inference

The need for a storage insert user fits an adapter that applies state overrides
before a simulation. That caller has not been compared here.

## Limits

- References: `offline.log` counts equal, open and differing ones. Open ones are
  imports without a body here (foldhash's global seed, memcpy, memset, jemalloc,
  unwind resume). Differing ones are callees that this build has with other
  bytes: the store lookup 0x43c8f80 (a stand-in here), `DbAccount::new_not_existing`
  0x5be5c20 and the account table growth 0x4efcfc0. All three are matched by
  other packets. No data reference is wrong.
- Two fields of `basic` are TPOFF32 offsets of foldhash's per-hasher counter.
  Both hold -1400 in the target. The value itself comes from the final link and
  is not derived here.
- The object's frame entry for `commit` ends in four more DW_CFA_nop bytes. It is
  the last entry of its object, which LLVM aligns to eight bytes.
- One field of `commit` (+3052) belongs to `shufpd` with an immediate byte after
  it. check.py resolves it to the constant 0x450790 and compares its 16 bytes.
- `EvmDb` is the node's name in earlier packets. The probe's store has another
  name, so the symbols differ from the node's.
- No single variant tried produces both functions at once.
- Unplaced objects only. Final link placement and runtime behaviour are untested.

Controls in check.py: a changed code byte, changed data objects, a shortened
frame, a changed CFA program, a changed opcode and an omitted relocation field
are all rejected.
