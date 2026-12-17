# RE-009 #3910 · Does token byte +0x28 control directory release?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before `c3d6659cdce9b476be3652837e606af495080d1e`, after
`f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50` plus the singleton change.
The intervening RE-010 commits left both crates unchanged.

## Evidence

[Directory lifetime](../RE-009-node115-owned-dir-lifetime/README.md) left
the byte unnamed. [Foundation](../RE-001-node115-foundation-daily-liner/README.md)
already attributes the alternate writer to a suffix retry. [Trace](trace.log)
joins those observations to the allocation and decodes which cleanup runs
at each throwing call. Addresses below are ELF VAs in hex. FDE rows give
start, exclusive end, length, section, FDE, CIE, LSDA and index.

* 1696370 calls 64e11e0 → 1560e30 with output at rsp+118. Duplicate
  insertion branches at 1560ece to the panic arm. Success writes zero
  at 1560f96. Compare 15467d1 → 64e0fb0 → 1560ab0, where first success
  writes zero at 1560d31. Collision leads through 1560b80 → 64e11d8 →
  1564620 and a second insert at 1560c2d. Only retry success writes one
  at 1560c6d. Both writers use rbx = incoming rdi.
* The byte at rsp+140 travels in lane 8 of xmm3 from rsp+138 to rsp+d8,
  then from rsp+e0 to rsp+78 as the low byte of a qword. At 1696436
  that qword lands at allocation+50 in the 58-byte (hex) allocation.
  The token starts at allocation+28. Other bytes of the qword are
  outside this claim.
* LSDA 18cf94 maps the strict call to 169670a, which cleans up the
  incoming path alone. The allocation failure handler call at 16966ed
  instead maps to 16966f5 → 16966fd → 1696780 on the staged object at
  rsp+28. This describes unwind metadata, without assuming OOM unwinds.
* LSDA 18cfc4 maps the build-mode Once call at 1696811 to 169681c.
  After path cleanup, 1696834 adds 28 and 169683b calls 1696730.
  Its 1696737 and normal release 16967b2 both call 64e10a0 → 1570bf0.
  If release itself unwinds, 18cfb8 and 18cfc4 select 1696760 and
  1696848 respectively for name cleanup without a second removal.
* The release routine reads token ranges [08,18) and [18,28) and
  replaces rdi at 1570c33 before formatting and removal at 1570c60.
  Neither read includes the flag. No flag-dependent branch was found
  on these paths. The copy at 1696410 consumes the containing word.

## Interpretation and replay

Model the byte as a boolean recording suffix fallback. Strict acquisition
always sets false, even for a path ending in digits. The private unit test
checks offset and size on Rust 1.95.0, flips only the flag and reacquires
the exact key after drop. [Offline results](tests.log) retain both runs.
The five in-memory bit flips test LSDA and instruction checks independently
of the digest. No artifact edits or captured execution.

From repository root with Python 3.12.3 and GNU binutils 2.42, run

```sh
make index fde-index
p=research/work-items/RE-009-node115-db-owned-rename-flag
python3 "$p/trace.py" > work/db3910.trace
cmp "$p/trace.log" work/db3910.trace
export CARGO_TARGET_DIR=$PWD/work/db3910
cargo +1.95.0 test --locked --offline --manifest-path src/node115-db/Cargo.toml --lib owned_db_home
cargo +1.95.0 test --locked --offline --manifest-path src/node115-db/Cargo.toml --test owned_directory
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The trace selects instruction starts after full FDE disassembly and
omits symbol annotations. No byte masks, rebuild comparison, transitive
helper identity or gate claim. The source field type is inferred. A
separate question is whether a stream caller branches on the copied flag.
