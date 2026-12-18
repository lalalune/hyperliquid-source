# RE-009 #3923 · Error cleanup on the block worker's missing-signer path

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 552942ee56. ELF virtual addresses. Static analysis only.
This follows the [signer debit](../RE-009-node115-abci-signer-debit/README.md)
at 0x22edc95 back to the two sites that discard unsuccessful queries.

## Observations

The worker FDE [0x22ed900, 0x22ee14d) calls 0x2308120 at 0x22edbd3
on ordinary retry and at 0x22ee0d1 on the debit landing pad's non-418
arm. The lookup's miss tag 149 indexes entry 88 in the first table,
0x5e9d98. The destination 0x2308274 restores the stack and returns.
Successful lookups use tag 418 and skip this cleanup. The two other
tables of the outer function start at 0x5ea008 and 0x5ea070.

The outer drop passes its field at +16 to 0x230d060 for tag 352.
That function uses table 0x5ea3f0. Both its direct tail jumps at
0x230d0ab and 0x230d19f select 0x2311590. The outer drop's three
direct I/O cleanup edges all select 0x2308f50. The [earlier outcome
probe](../RE-009-node115-abci-executed-rows/README.md) treated this
outer function as opaque.

## Implementation and comparison

[inner.rs](inner.rs) exposes the nested drop in the MIT [vaults
probe](../RE-001-i3925-vaults-error-drop/README.md). Its Cargo files,
source and 418-tag model are unchanged inputs. The model has 112-byte
storage. Its filler payloads, names and other invisible fields remain
hypotheses. This is a comparison of generated destructor code.

| Start | FDE | Bytes | Raw equal | Equal outside RELA | Matching / same-size FDEs |
|---|---|---:|---:|---:|---:|
| 0x2308120 | 0x10f3a30 | 479 | 439 | 431/431 | 1/34 |
| 0x230d060 | 0x10f4658 | 379 | 351 | 347/347 | 1/122 |
| 0x2311590 | 0x10f51d8 | 224 | 208 | 208/208 | 2/258 |
| 0x2308f50 | 0x10f3be0 | 209 | 189 | 189/189 | 34/114 |

Four whole rustc STT_FUNCs and four whole target FDEs. Zero raw-equal,
four relocation-qualified, zero unmatched in the selected build. Three
new rust-core dependencies under foundation (1,082 bytes). No ABCI
first-party credit. The other matching nested body at 0x5957380 is
excluded. The I/O helper is already registered. The check binds the
calls from the two unique parents to distinguish the relevant copies.

[compiled.json](compiled.json) retains each field, addend, raw difference,
target binding, unwind record and census. [bodies.bin](bodies.bin) contains
unplaced compiler output. Only the 29 four-byte PC32, PLT32 and GOTPCREL
fields are excluded. All bytes agree after placement. The verifier checks
225 signed table entries against their object relocations, the sized free
slot 0x64df4a0 resolving to 0x635de30, and the unwind PLT 0x63f0a50
through 0x64ee178. CIE comparison normalizes the personality operand.
CFI agrees with four additional trailing DW_CFA_nop bytes in the T
object. All 84 LSDA bytes agree.

Two release builds agree. Redirecting tag 149 to the payload arm for
62 fails, as does a low-bit change at each of the 1,291 placed bytes.
With the cold call-site inlining threshold lowered from 80 to 45, the
outer size stays at 479 while inner, T and I/O shrink to 348, 193
and 173. Those three fail the extent test. This explains why checking
the outer body alone would miss helper differences. It does not recover
the original compiler flags. Dynamic vtable calls, allocator internals,
the remaining error payloads and whole worker are open. No gate change.
Next compare the worker's map cleanup at 0x2301f80 on the same landing pad.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools, Capstone 5.0.7,
GNU ar, rustc 1.95.0. ThinLTO, opt-level 3, overflow checks, one local
codegen unit, four Cargo jobs, CFLAGS=-g0. [offline.log](offline.log)
gives the invocations. Initial capture used --write. The build reads
vendored dependencies offline and runs neither captured nor probe code.

```sh
D=research/work-items/RE-009-node115-abci-signer-cleanup
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node > work/replay25b.log
cmp "$D/offline.log" work/replay25b.log
python3 -B -m unittest tests.test_action_wire_error_drop_glue_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
