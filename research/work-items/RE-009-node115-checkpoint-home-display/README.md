# RE-009 • Worker and scan checkpoint directories

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. The question is how
the checkpoint receive worker renders the path used to probe a directory
and later publish its shard marker. Implementation and integration tests
are in `src/node115-db/src/db_home{.rs,/checkpoint.rs}` and
`src/node115-db/tests/checkpoint_home.rs`.

## Observations

* In 0x5a64aa0, the call at 0x5a65181 supplies storage at +0x550 to
  0x59ff960. The pointer and length at +0x558 and +0x560 feed 0x1500a60
  via 0x64e0928. The zero branch goes to 0x5a652a9. The other branch
  references the existing checkpoint warning and reloads the two words
  for another directory test at 0x5a65267. Only two positive tests reach
  0x1561530 with the ten bytes `remove_dir` and ECX zero. A nonzero
  returned pointer is disposed through the first vtable entry before
  continuing. See [admission](../RE-009-node115-checkpoint-kvs-admission/README.md)
  and [the predicate](../RE-009-node115-db-hub-ownership/README.md).
* Two other calls at 0x5a65dc7 and 0x5a69618 invoke the same builder.
  The latter writes to RSP+0x370. The pointer and length at +0x378 and
  +0x380 go to 0x1696b10 through 0x64e20c8 with EDI 2. That routine
  calls [the shard marker formatter](../RE-009-node115-db-shard-guards/README.md)
  at 0x1696b22 and the empty file helper through 0x64e09e0. This binds
  the directory spelling to the `CHECKPOINT_COMPLETE_EVMSTATE` suffix.
  These call sites alone do not prove identical home and height values
  across asynchronous states.
* The first formatting operation passes 0x5a2edc0 and the template at
  0x434739 to the formatter at 0x141e3a0. The second uses String display,
  the slash at 0x43aa84 and unsigned decimal formatting. The normal
  return at 0x59ff9fa restores the stack without returning the output
  address in RAX. The [gossip instance](../RE-012-node115-gossip-evm-checkpoint/README.md)
  has that extra instruction. The storage implementation uses a private
  Rust method returning String and a public PathBuf conversion.
* 0x59ffa30 references the same outer display in its exact scan. The
  latest scan at 0x4468e30 instead uses 0x44dbed0, also referenced by
  0x44681e0, 0x38c40f0 and two distinct diagnostic templates in 0x38c56f0.
  Both callbacks use 0x1696d50 to display the borrowed String. The
  [prior isolated comparison](../RE-009-node115-checkpoint-home-selection/README.md)
  retains the instruction scheduling mismatch. A standalone binary trial
  also placed its first relocation at +29. The integrated library emits
  it at +22 and follows the same second-level display binding as #115.

## Comparison and limits

The [comparison](verify_display.py) reads complete ELF FDEs and follows
the compiler's local section and cross-object references from the directory
FUNC in the library. [Records](records.json) include raw target bytes,
[unmodified compiler bodies](rebuilt.hex) by offset, raw differences,
symbol names, template data, GOT bindings and caller evidence. Only the
four-byte PC32, PLT32 and GOTPCREL operands with addend −4 are masked.
Each resolved destination is checked separately.

| FDE | Bytes | Raw agreement | Outside relocation fields |
| --- | ---: | ---: | ---: |
| 0x59ff960 | 198 | 168 | 162/162 |
| 0x5a2edc0 | 61 | 50 | 49/49 |
| 0x44dbed0 | 61 | 50 | 49/49 |

Only these three first-party ranges are new. 0x59dbfb0, 0x1696d50
and 0x43cd590 were checked as dependencies and already have owners.
The earlier guard fixture also regained the 142-byte reserve helper
at 0x1695f80 in both builds. Its [127-byte negative](../RE-009-node115-db-shard-guards/prior-reserve.json)
is retained. No registered guard body changed. No worker state machine,
complete scan, underlying filesystem, async scheduling, transitive
allocator, unwind table or linked ELF equivalence follows from this.

The literal renderer preserves an empty home as an absolute prefix.
DbHome keeps empty fixture paths relative and keeps non-UTF-8 paths
as native paths. Those two convenience cases are outside target matching.
Tests compare encoded bytes to detect doubled separators that ordinary
Path equality can hide.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ThinLTO with overflow checks,
tikv-jemallocator 0.6.0, Python 3.14.10 and Capstone 5.0.7. Run from
the repository root with the locked dependencies available offline.

```sh
a=research/work-items/RE-009-node115-checkpoint-home-display
bash "$a/check.sh"
(cd "$a" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both build directories produced identical probe binaries
and evidence. Three tests passed in debug and release in each directory,
and the release probe checked 40 path spellings. The verifier decoded
7,239 instructions in 13 FDEs and exercised each of 383 byte changes,
including redirects inside all 72 masked bytes across six comparisons.

Runtime logs: [Offline tests and comparisons](validation.txt). The captured
node was only parsed statically.
