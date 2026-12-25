# RE-008 #3926 — Which iterator failure sites feed the membership gate?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and Rust source revision dd627f343ff3dc7f48de926f934d230a443c1f0c.

## Reproduce

From repository root with rustc 1.95.0, LLVM 22.1.2, Python 3.12.3 and
pyelftools 0.33 as in the sibling replay.log, use the same two builds.

```sh
p=research/work-items/RE-008-node115-stake-count-gate
bash "$p/member-map-iterator-2387b20/run.sh"
python3 "$p/member-iterator-locations/trace.py"
```

The trace rechecks the paired objects, target digest, FDEs and calling
edge from src/node115-stake-count-gate/member_map.rs. It reads linked ELF
files statically. No execution of panic paths or captured software.

## Evidence

Previously the four iterator relocations were pinned only on the target
side. trace.log follows both linked implementations through signed RIP
displacements and symbol-zero R_X86_64_RELATIVE addends. All addresses
are ELF VAs. The two LEAs at 0x2387d18 and 0x2387d27 reference 0x642fbc0
and 0x642e318 respectively. Both 24-byte records match raw including
zero pointer placeholders. Their relocated paths match over 95 bytes
at 0x43a956, identifying alloc btree navigate.rs at 534 column 47 and
161 column 36 in that order. Swapping the records fails comparison.

Both indirect calls use 0x64df830. The callee loads the same 43-byte
message at 0x46e992 as the linked Option failure routine. The following
names are inferred from linked symbols, complete target FDEs and call
order. Each mask is a four-byte RIP displacement at a decimal offset.

| Start | Local symbol suffix | Raw equal | Mask offsets | Next slot |
| --- | --- | --- | --- | --- |
| 0x1680c10 | unwrap_failed | 17/25 | 10, 21 | 0x64df730 |
| 0x1680e60 | panic | 14/18 | 14 | 0x64df6b8 |
| 0x1680e80 | panic_fmt | 40/44 | 40 | 0x64e1f30 |

All 71 unmasked bytes agree. Flipping each low bit separately breaks
equality. These are linked comparisons using the installed Rust standard
library. All three windows already have foundation records. Attach the
edges to the membership evidence only, with no new registry bytes or gate.

## Remaining scope

The last slot resolves to 0x5c826c0 versus local 0x36ac0. Handler identity,
unwind effects and reachability from valid trees remain open. Next resolve
the distinct membership count overflow location at 0x643b488 and its
caller context. No whole-ELF or validator eligibility claim.
