# RE-009 #3910 · How Storage forces the shared argument cache

**All 140 selected references converge on 45 calls to initialize the same
Foundation string.** Storage checks readiness and discards the value at
these sites. The owner that wins initialization writes the entire string
before publishing zero. If initialization unwinds, that owner publishes
two. The next force operation can claim the poisoned lock but its callback
panics before invoking the initializer again.

This is static evidence for Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses. Source pins correspond to
`c26704e81e104b5738a84c957f8f538df3b04088`. No captured node or generated
library ran. Names such as `ARGUMENTS` and `OwnedDbDir` are inferences
backed by the Rust experiments below. No ownership, registered byte counts
or project gates change here.

## Which references establish the mechanism?

[sites.py](sites.py) decodes all 7,715 instructions in the 25 complete
[caller FDEs](owners.tsv), totaling 35,521 bytes. It rederives the
RIP-relative operands inside the 32-byte cell from each body and requires
a one-to-one match of instruction, field offset, kind and destination with
the selected [Storage inventory](../RE-009-i3910-storage-integration/cells.tsv).
The previous [relocation review](../RE-009-i3910-relocation-review/) and
[RELRO analysis](../RE-009-i3910-storage-relro/) identify the object.
This replay follows the pointers and branches that use it.

| Evidence | What it establishes |
| --- | --- |
| 50 loads, 45 address calculations for `0x64f01c0`, 45 for `0x64f01d8` | Every selected load reads the state word at +24. No direct payload read at +8 or +16 appears here. |
| [51 conditional tests](guards.tsv) | A load at `0x38b38c1` survives a separate AL branch. The two paths test ECX at `0x38b38cf` and `0x38b397d` and reach different slow arms. |
| [45 slow arms](calls.tsv) | Six pairs of tests share one slow arm per pair. For example, the branches at `0x3d4c7f8` and `0x3d4c83f` both reach the call at `0x3d4c87c`. |
| 39 direct rejoins, six equivalent tests | Four direct rejoins restore an argument first. Each equivalent test compares preserved BPL with 20 and exchanges `ja` and `jbe` while retaining both destinations. |
| 28 cleanup landings, 17 explicit zero landings | The latter are `-/0` in the call-site table. These classifications describe the local caller if the force call unwinds. |

For each nonzero guard the verifier follows two distinct stack slots.
RDX points to a slot holding the address of another slot, which holds the
cell address. Five slot addresses were prepared earlier. On those paths
the backward walk requires one definition of the carried RBX, R13 or R15
as a stack address, with no intervening stack movement or register write.
It assumes the SysV callee-saved convention on normal calls.

RDI is the state address, ESI is 1, RCX points to `0x63fe250` and R8 to
the `std/src/sync/once.rs:219:20` location at `0x63fe278`. All calls use
the RELATIVE slot `0x64df9f0` for `0x5c87d50`. [Seven further calls](other-once.tsv)
reach that same Once routine with the same source location. Their
`0x64e0918` slot selects `GLOBAL_HOME` at `0x64f06c0`, state offset +80
and different method tables. These are excluded from the 45.

There is no additional RELATIVE pointer into this 32-byte cell. The only
RELATIVE pointer to the initializer is the first word of this cell. No
direct or RELATIVE-resolved call or unconditional jump in the selected
FDEs selects the getter, initializer, method or shim. We leave 64
register- or base-relative transfers unresolved. This inventory cannot
exclude indirect or transitive reads elsewhere.

## What the initializer publishes

[transition.py](transition.py) checks the following instruction sequences
and exception ranges. The shared Once interpretation builds on
[prior dispatch](../RE-005-node115-bridge-request-mutation/withdrawal-once-dispatch/),
[poison](../RE-005-node115-bridge-request-mutation/withdrawal-once-poison/)
and [futex](../RE-012-once-futex-publish-115/) work.

1. The initial state is 3. Low bits 2 or 3 permit a forced claim at
   `0x5c87d93` by locked compare-and-exchange. Running is 1, with bit 4
   preserved. Low bits 0 return. A contender can change 1 to 5 at
   `0x5c87dc8`. The wait loop rechecks the word and uses syscall 202,
   operation `0x89`, repeating on errno 4.
2. The winner sets the local result word to zero at `0x5c87e2e` and a
   byte at +4 to the previous low bits' equality with 2. At `0x5c87e44`
   it calls method offset +32, resolving to `0x155fd80`. Offset +24
   resolves to a separate, similar shim at `0x1568980`. The method
   consumes the stack option by zeroing its slot at `0x155fd8b`.
   The global cell still holds its initializer.
3. A missing capture uses `once.rs:219:49`. A previous poison selects
   `0x155fdc8` and the diagnostic at `0x5c9d1a0`, with
   `lazy_lock.rs:410:5` and the message “LazyLock instance has previously
   been poisoned”. Only the ordinary path reaches the indirect call
   at `0x155fda2` through the first cell word. RDI points to a temporary
   result at `[rsp+8]`.
4. The [2,364-byte callback](../RE-009-i3910-arguments-proof/) at
   `0x1568de0` saves the output pointer at `[rsp+0x78]`. Stores at
   `0x156960e`, `0x1569611` and `0x1569615` dominate its sole normal
   return at `0x1569645` in the direct intraprocedural graph. They write
   `(n,p,n)` for final trimmed length `n`, with pointer 1 for an empty
   result or allocated and copied bytes otherwise.
5. The method stores the length at global +16 at `0x155fda9`, then
   capacity and pointer at global +0 at `0x155fdb2`, replacing the
   callback pointer. On return the exchange at `0x5c87e4a` publishes
   zero. The separate getter at `0x1560a40` reads +8 and +16 on both
   the ready and slow-return paths.
6. The trailing slash check for a selected `/cham/` item at `0x15692ca`
   can reach the assertion at `0x1569676`, `base/src/build_mode.rs:28:13`.
   The local landing at `0x15696c8` cleans up and resumes at `0x1569717`.
   The method has no local LSDA. Once protects `[0x5c87e38,0x5c87e47)`
   with cleanup at `0x5c87f3c`. It exchanges 2 at `0x5c87f44` and
   resumes via `_Unwind_Resume@plt` at `0x63f0a50`. Both exchanges
   inspect old bit 4 and, if present, wake waiters with syscall 202,
   operation `0x81`, count `0x7fffffff`.

[protocol.py](protocol.py) enumerates [15 states and 22 changing edges](protocol.tsv)
for this description. Each state records the word, owner phase, number
of initializer invocations and payload status. Only 0, 1, 2, 3 and 5
occur. No ready state has partial data and no path calls the initializer
twice. Failed claims, unchanged waiters and ready observations collapse to
stutters. This model assumes ordinary object lifetime and valid memory
access, a consuming option, successful normal cleanup or propagation of
the original unwind. Aborts, nested cleanup failures, scheduling, liveness,
arbitrary writes, a Rust memory-model proof and reachability from startup
are outside the model.

## Does the actual directory owner share that cell?

[active.rs](active.rs) links the checkout's locked libraries in four
configurations. [compiler.json](compiler.json) records the surviving
typed cells and direct PC32 references. The comparisons below concern
these linked exports only.

| Link | Observed 32-byte cells | Consequence |
| --- | --- | --- |
| `standalone` | Foundation, discovery, DB | Independent `scan` and DB defaults leave three separate initializations. |
| `owner` | Foundation, DB | Injecting the DB method into `scan_with_mode` reduces three to two. |
| `shared` | Foundation | An artificial control redirects the force and scan to Foundation and omits directory release. |
| `integrated` | Foundation | The real `node115-db/shared-arguments` feature, DB force, `scan_with_mode`, directory and final Arc release retain a single cell. |

In the integrated library `read_base` and the DB method share cell
`0x5a070`, method table `0x57250` and the same Once callee. The DB method
uses offsets `[24,0,24]`. The getter also reads +8 and +16. The three
scan calls at offsets `0x1546`, `0x1551` and `0x15a2`, the by-value
directory release at +0x30 and the final Arc release helper at +8 all
resolve to the DB method.

[release.py](release.py) checks the [target ArcInner destructor](../RE-009-i3910-storage-owned-dir-arc-drop/)
at `0x1696780`. The force call `0x1696811` returns to `0x1696796` or
unwinds to `0x169681c`. Both routes conditionally release the directory
buffer using fields +16 and +24 and then release the registration at +40.
The linked integrated Arc helper follows the same field order on both
paths, with cleanup at +0x72. Its 179-byte extent, allocator and call
boundaries differ from the target's 231 bytes. The integrated initializer
is also 2,598 bytes. Neither earns a byte match.

## Compiler controls and limits

[source.py](source.py) compares a separate typed Rust link containing
both a getter and an accessor whose result is discarded. It reuses the
[prior allocator ABI model and source](../RE-009-i3910-arguments-proof/),
including deliberate line alignment, a second `2>&1` needle in another
helper, 16 base codegen units, one ThinLTO library unit and import limit
190. These are experimental choices. The independent
[PROGRAM cell](../RE-009-i3910-program-proof/) is outside this test.

| Body | Target | Bytes | Raw equal | 4-byte fields | Fixed equal |
| --- | --- | ---: | ---: | ---: | ---: |
| Getter | `0x1560a40` | 107 | 67 | 10 | 67 |
| Once | `0x5c87d50` | 540 | 508 | 10 | 500 |
| Method | `0x155fd80` | 78 | 66 | 3 | 66 |
| Shim | `0x1568980` | 78 | 66 | 3 | 66 |
| Initializer | `0x1568de0` | 2,364 | 2,149 | 54 | 2,148 |
| Poison | `0x5c9d1a0` | 29 | 19 | 3 | 17 |
| Total | | 3,196 | 2,875 | 83 | 2,864 |

Only compiler `.rela.text` fields of types PC32, PLT32 and GOTPCREL
are masked, using four bytes per field in each image. Raw agreement
includes coincidental bytes within those fields. All 2,864 remaining
bytes agree. The historical integrated link independently agrees at 727/832
raw and 716/716 fixed bytes across the five bodies excluding the initializer.
The normalized LSDA call-site rows agree for Once (three) and the separate
initializer (twelve). No complete CFI, LSDA action-chain, original compiler
configuration, universal callee placement or whole-ELF match follows.

[probes.sh](probes.sh) retains three additional controls. The read-only
build keeps the getter. Plain `Once::call_once` passes zero. Explicit
`LazyLock::force` passes one but uses a GOT guard and separate method
tables for the same cell in this configuration. Matching the flag, size
or Once target alone would misclassify calls.

## Replay

From the repository root, with Python 3, Capstone 5.0.7 and pyelftools
0.33, run the static replay and [corruption tests](checks.py).

```sh
p=research/work-items/RE-009-i3910-arguments-force
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
```

For all eight fresh Rust links use Linux x86-64, rustup 1.95.0 with LLVM
22.1.2, GNU binutils and the pinned checkout. [INPUTS.sha256](INPUTS.sha256)
lists 529 source paths for an isolated replay. The source check is revision-sensitive.
Use a fresh output directory under ignored `work/`.

```sh
out=$(mktemp -d work/arguments-force.XXXXXXXX)
bash "$p/build.sh" "$out"
python3 -B "$p/verify.py" --objects "$out" --sources --self-test
```

[offline.log](offline.log) contains two independent one-job Linux builds
and full replays. All eight output digests and both verification logs
agreed between these two workers. The static replay authenticates the captured file before applying
private read overlays and rejects 226 controls. These cover every selected
operand and every force flag, delayed captures, control flow, dynamic
slots, the other object, initial state, dispatch, stores, wake and unwind
behavior, retry after poison and publication before the final store.


### Sparse checkout control

The original [two-worker log](offline.log) has SHA-256
`cdfc18a2da1369186d844ff187ad325326ff51349d81cf2c6810ca9414bd7287`.
Its 528-entry list (`686ee7b0987488a9912c6cc3583cd9047ceaa573f2907972c8029a0e25445445`)
omitted `src/node115-db/rocksdb-checkpoint/retry.rs`. Both staging trees
already had that file. A fresh directory containing only those 528 files
failed at the explicit include in `src/db_home/maintenance.rs:9`. Adding
the file from the same revision gives the current 529-entry list
(`b18bf6fa3a8ba84dac2b2ed7b5c331f6f9a9ba9666c157f505189b57c79b3703`).

[Clean replay](sparse.log), SHA-256
`36f64dfe5509762eae955f2503bb8b98a35cdfc3acfd88df9373e45c74009964`,
retains that failure, the eight fresh links and the initial rejection of
changed `compiler.json`. Only the traceback's working directory was
shortened. The integrated library's placements moved. Its five bodies
agree at 726/832 raw and 716/716 fixed bytes, with the same 29 four-byte
fields and LSDA rows. For fresh links `source.shared_gate` follows the
new addresses. `verify.py` compares the original graph after subtracting
the start from call and cell-reference PCs in the two active accessors,
omitting active absolute addresses and masking exactly those compiler
fields. The saved raw results remain intact. Three extra controls change
a fixed byte, a relocation offset and the call offset.

To repeat the sparse build use a fresh root with the files named in
`INPUTS.sha256`, preserving their paths, and make the pinned artifact
available at its usual relative path in that root. Run
`bash "$p/build.sh" "$out" "$root"` and pass `--root "$root"` to the
same verifier with `--objects "$out" --sources --self-test`.
