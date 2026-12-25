# RE-002 #3929 · Bulk-load options through two #115 open adapters

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository revision `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582`.
Scope is vendored-crates, librocksdb-sys, static caller and ABI evidence.

## Finding

The native pointer configured for bulk load occupies **wrapper +0x20** in
three caller frames. Two additional configuration sites connect to different
open adapters. Both recover that same field and feed the same relocated C
entry. This joins the earlier single setup in
`RE-009-node115-i3910-a` and the shared open helper in
`RE-009-node115-core-l1-open-instance-sharing` with the following
independently decoded caller evidence.

| Bulk call VA | Native pointer saved and reloaded | Wrapper passed in RSI | Next open call | Adapter |
|---|---|---|---|---|
| 0x2ad9197 (baseline) | RBX+0x628 | RBX+0x608 | 0x2ad9269 | 0x2a0e110 |
| 0x2cade37 | R12+0x3c0 | R12+0x3a0 | 0x2cadefc | 0x2a0e110 |
| 0x5a653b6 | R13+0x5c8 | R13+0x5a8 | 0x5a65489 | 0x5828160 |

On each non-null fallthrough, the result of the call via 0x64e6c58
is stored, passed with ESI=1 to the byte setter via 0x64e7378, reloaded
into RDI and passed via 0x64e7380. Its destination 0x5d34c70 jumps
to 0x60b2170. The ten writes there leave byte zero intact. In particular
the qword at +0x290 splits into 6 and 1, and +0x318 splits into 2 and
2^30, using two separate RIP-relative pool entries. The +0x290 offset
also matches the second construction address in the 0x590 allocation path.
The log gives every store width and value.

The first adapter retains RSI in R12 and reads [R12+0x20] at 0x2a0e313.
RCX points to 0x6026d8. Its zero byte selects the signed table entry at
0x6012ec leading to 0x2a0e82e in 0x2a0e800. The second retains RSI in
RBP and reads [RBP+0x20] at 0x5828477 before calling 0x5828940 directly.
The calls at 0x2a0e845 and 0x582896e both move inner to RDI, the incoming
RDX to RSI and a zeroed stack slot's address to RDX. Slot 0x64e6f90
resolves to 0x5d33cb0, which saves RDI in RBP and passes it in RSI at
0x5d33cf4 to 0x5e65530.

## Interpretation and limits

The independent implementation's licensed comparison manifest is
`src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/Cargo.toml`.
Its rocksdb/db/c.cc functions rocksdb_options_create,
rocksdb_options_set_create_if_missing, rocksdb_options_prepare_for_bulk_load
and rocksdb_open explain the four slots in order. The last passes
options->rep to DB::Open. The writes agree with rocksdb/options/options.cc
Options::PrepareForBulkLoad, including the buffer pair, two levels, disabled
automatic compaction and 2^60 maximum compaction bytes. The sibling
rocksdb-0.21.0/src/db_options.rs and db.rs use self.inner and opts.inner
at these FFI calls. Names and field meanings are inferred. Neither source
version, Cargo ownership, build flags nor binary equivalence is established.

The verifier reads the ELF directly, checks the selected pcrel signed
four-byte FDE ranges and hashes their full unmasked bytes. It follows one
local control-flow path per transfer, checking preserved base registers
under SysV AMD64. It assumes ordinary call preservation and no hidden
alias writes to the saved handle. It does not prove branch feasibility,
runtime success, exhaustive callers or a stable Rust layout across builds.
No catalogue difference fields or candidate byte matches are used.

## Offline replay

Tested with Python 3.12, Capstone 5.0.7 (x86-64 Intel) and pyelftools 0.33.
Run from the repository root with the pinned ELF and vendored sources.

```sh
p=research/work-items/RE-002-node115-local23-librocksdb-sys-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Both in-memory controls were rejected after authenticating the original.
Subtracting eight from the displacement at 0x2cade37 redirects it to
the valid flag setter slot. Subtracting eight from the reload displacement
at 0x5a653af selects +0x5c0 instead of +0x5c8. No target execution or
shared file changes. The packet contains this record, verify.py, offline.log
and MANIFEST.sha256.
