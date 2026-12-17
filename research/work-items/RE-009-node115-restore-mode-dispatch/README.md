# RE-009 · Restore a selected EVM row into a registered home

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static analysis and
synthetic filesystem tests only.

## What does the copy mode change?

The [exact-height caller](../RE-009-node115-exact-evm-restore/README.md)
at 0x3915ed5 clears ECX. The caller at 0x434bb4f passes one. Both pass
the descriptor returned by [preflight](../RE-009-node115-evm-restore-preflight/README.md).
The [independent Rust routine](hub.rs) preserves this ownership transfer.
Its borrowed row has the path slice at +8/+16 and height at +24.

* At 0x44682e6 the saved mode selects two copies of the live path logic.
  Both use selector 2 and the same source location for the first copy.
  Only the set arm saves the height before the first copy, constructs
  the height directory and checks the shard-specific completion marker.
* An existing regular marker skips the second copy and hash file. A
  global marker alone leaves both enabled. The second copy at 0x44684dc
  still uses the historical source. The helper at 0x1505a50 checks the
  marker again. An error from it is released at 0x446852f and execution
  reaches the hash test. A regular source selects 0x1505de0.
* Both paths converge at 0x4468724. The writer takes a reference to the
  original row height and the live `cp_checkpoint_height` path. Its error
  is disposed at 0x446879f. The normal result moves the descriptor.
* Failed live preparation or failed copies reach four unwrap sites in
  db/src/db_home.rs, lines 286, 291, 302 and 310. The landing pad releases
  the owned descriptor through 0x44e4920. The tail jump goes to 0x3932230.
  This BTreeMap destructor uses the same dying iterator and Arc release
  as the [constructor](../RE-009-node115-evm-hub-release/README.md).
  The unwrap diagnostic vtable at 0x648c5d8 supplies the error drop.

## Comparison

| Complete FDE | Role | Bytes | Raw equal | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x44681e0 | Both restore modes | 2434 | 1981 | 114 |
| 0x44e4920 | Descriptor cleanup | 40 | 32 | 2 |
| 0x3932230 | Directory map drop | 214 | 190 | 6 |
| 0x44e0800 | Error drop | 8 | 8 | 0 |

A local shard path helper yielded 2,392 bytes. Compiling it in the
filesystem library yielded 2,427. Moving the sidecar path helper to the
same library gave 2,434, restoring the separate formatter loads at
0x4468573 and 0x44685cd. These are code generation observations. Other
source organizations may compile identically.

The [verifier](verify_dispatch.py) follows both calls, checks the
[height and sidecar evidence](../RE-009-node115-restore-height/README.md),
then checks the live FUNCs in the linked probe against saved Rust objects.
Only four-byte PC32, GOTPCREL and PLT32 operands are masked. Addends are
-4 except for the build mode state at static+24, with PC32 addend 20.
The verifier checks each destination, static, table and location. Original
and local source coordinates are retained separately. A bit change at
each byte must fail the body or destination test. See the [raw rebuilt
bytes](rebuilt.hex) and [comparison records](records.json).

## Boundaries

Only the first row is a new first-party function. The other three are
dependency glue. The child comparisons retain different bodies for the
home formatter, marker, predicates, directory and file copies, marker
write, height serialization, error formatting and tree traversal.
The [offline boundary](files.rs) supports regular files in synthetic
trees. It renders the [copy arguments](../RE-009-node115-restore-directory-copy/README.md)
and creates hard links directly, without executing the shell or node.
It omits native metadata handling, real retry sleeps and races. The
height writer handles only this decimal leaf. The probe uses a local
temporary file for publication. No transitive helper, relocation table,
whole component or executable identity claim follows.

## Evidence

Change types: non-ui

Test results: Two Linux x86-64 target directories reproduced the same
linked digest and records with Rust 1.95.0, ThinLTO, 16 codegen units,
overflow checks, jemalloc and Capstone 5.0.7.

Proof of change: [Ten cases](fixture.rs) execute the compared function.
The six normal returns preserve Arc identity. The four expected panics
release the registration and allow the same directory to reopen. File
checks include zero and maximum heights, inode equality, both marker
kinds, absent hashes, ignored write errors and partial results after
a copy failure.

Runtime logs: [Offline runs](validation.txt). Run from the repository
root with cached locked dependencies.

```sh
p=research/work-items/RE-009-node115-restore-mode-dispatch
TMPDIR=/dev/shm bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```
