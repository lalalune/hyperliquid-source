# RE-007 #3916 · Owned mark bridge and Rayon join

Risk, dependency `vendored-crates`. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are
unrebased virtual addresses. Only rebuilt Rust runs. The ELF is static input.

## Evidence

| Complete #115 FDE | Earlier rebuild | Rebuild | Raw equal | Equal outside fields |
|---|---:|---:|---:|---:|
| `0x29f9d30..0x29fa058` bridge | 565 | 808 | 754 | 753/753 |
| `0x2951bf0..0x2952242` join | 1,218 | 1,618 | 1,479 | 1,470/1,470 |

These are two dependency instances. Together with the [647-byte fold](../README.md)
they cover the three original [size mismatches](../../RE-007-node115-risk-mark-collect/README.md).
Each result compares a whole optimized STT_FUNC with the matching FDE.
They come from **separate builds**. The original five-window investigation
also identified two worker bodies, now registered elsewhere. No duplicate
credit, first-party credit or milestone change is sought here.

From the repository root with Linux x86-64 and the [fold prerequisites](../README.md),
including GNU binutils with Rust v0 demangling, run

```sh
P=research/work-items/RE-007-risk-mark-115
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/join/replay.py"
```

[build.py](build.py) uses temporary copies below ignored `work/`. It takes
the fold's source, pinned Cargo.lock and unmodified Rayon 1.10.0, with the
following changes confined to the temporary build.

* [dispatch.rs](dispatch.rs) adds an independently authored Rust adapter to
  the licensed rayon-core 1.12.1 registry. In `join_context`, the single
  changed call supplies the two inputs and a closure that constructs the
  existing task. The adapter follows `registry::in_worker` and
  `Registry::in_worker` in order. It checks the current worker first, then
  obtains the global registry and checks the worker again. It constructs
  the task after selecting the path and marks both fallback calls cold. It calls
  Rayon's existing `in_worker_cold` and `in_worker_cross`. The join body,
  scheduling, split, reduction, unwinding, allocator and ownership code
  remain upstream. No patch is applied to the checkout.
* The binary uses three codegen units for the join. The bridge uses five
  and includes five unrelated generic `LinkedList` users from the existing
  MIT [cleanup probe](../../RE-012-node115-tcp-write-polls/cleanup-tail/src/main.rs).
  They change codegen partitioning. They do not provide mark data or call
  the bridge. Source checksums guard both upstream edit sites and the user
  fixture. The settings are reproduction choices. The original node's
  partitions, exact source revisions and use of hints are unknown.

The normal profile is rustc 1.95.0 `59807616e`, LLVM 22.1.2, release level 3,
overflow checks, ThinLTO and 16 dependency units. Replay uses two clean target
directories with downloads disabled. It requires identical raw symbols, rows,
bodies and exception bytes for each profile. Across checkouts it compares Rust
paths and type arguments after demangling, excluding bracketed crate hashes
and anonymous label hashes and ordinals. For each anonymous operand the linked
program must supply the matching string or versioned dependency path and
line/column. The original object names remain in [records.json](records.json).

## Observations

The bridge makes the empty-vector folder at `0x29f9d6b`, calls the fold at
`0x29f9d9f`, then passes its result directly to `0x229ba90`. On split it
checks a length, obtains the worker, and writes an 88-byte closure on the
chosen path. It dispatches to `0x2951bf0`, `0x295a450` or `0x295cf20`.
An invalid split uses “mid > len” at `0x6020ba` and location
`rayon/src/vec.rs:221:35` at `0x6445198`. The rebuild instantiates Rayon's
`DrainProducer<u64>`, `FilterMapConsumer` and `ListVecConsumer`. In this
build the second call is the `FilterMapFolder::complete` wrapper. Similar
wrappers can share their generated code.

The join directly calls the bridge at `0x2951da8` and `0x2951f82`. Their
exception edges select catch-all `0x2952156` and cleanup `0x2952154`.
The latter, the overflow landing at `0x2952152`, and the unwrap landing
at `0x29521a4` converge on the copied-result cleanup. The two distinct
short jumps at +0x562 and +0x564 close the [previous cleanup gap](../../RE-012-node115-tcp-write-polls/README.md).
The checker uses the existing [signed-filter parser](../../RE-007-i3916-risk-ownership-join-unwind-r9/replay.py).
All 129 bytes including all 19 rows at `0x243f84` match. Three additional
alignment bytes in the object are zero. The bridge has no LSDA in either build.

The [raw compiler bodies](bodies.bin) have no edits. [records.json](records.json)
contains hashes, unmasked and raw differences, every object RELA row, target
references and controls. The 50 four-byte operands use PC32, PLT32, GOTPCREL
and the following TLS cases. All 14 GOT slots resolve through symbol-zero
RELATIVE entries.

* Bridge +0xe3 is GOTTPOFF. The repository comparator validates the
  register-preserving initial-exec to local-exec linker change from
  `mov rbp,[rip+disp32]` to `mov rbp,imm32`. Only those three prefix/opcode
  bytes are additionally excluded. The target displacement is −0x488. The
  separate 17-byte getter at `0x5bbd780` computes the same address from
  `fs:[0]`. The corresponding pair also agrees in the linked probe.
* Join +0x582 and +0x58a are TPOFF32 on the same local panic-count symbol
  with addends 0 and 8. The comparator checks the exact decrement and byte
  clear at −0x460 and −0x458. Neither admits opcode changes.

## Validation and limits

[offline.log](offline.log) records the two clean builds and five Rust tests.
The three fold tests are joined by fresh-thread and resident-worker cases
and by panic cases covering either side and both sides. They check sibling
completion before the panic resumes, with one and two workers. They do not
force a cross-registry race. All 50 operand redirects, eight instruction
mutations, six extent/overlap/start failures, two TLS changes and two LSDA
corruptions must be detected. `--write` regenerates this subpacket's records
and body file only.

In exploration the same dispatch without both cold hints produced an 808-byte
bridge with the split panic after both worker fallbacks. It failed the
byte comparison. The earlier [four-unit fold build](../README.md) still
produces a 558-byte bridge and a 1,586-byte join. No claim is made for those
bodies. These source experiments establish compatible implementations of
the selected windows. They do not establish the exact original source,
scheduler behavior on the captured node, unexamined callees, premium
arithmetic, absolute layout, or whole-ELF equivalence.
