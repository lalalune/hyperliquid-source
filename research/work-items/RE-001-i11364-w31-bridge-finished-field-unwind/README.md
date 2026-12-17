# RE-001 / #11364 / #3929: bridge finished-field unwind records

Component: **bridge**, worker 31. This packet adds unwind comparisons for the
three already body-matched copies of the `finished_withdrawal_to_time` field
serializer. All edits are confined to this new packet. No gate is advanced.

Target: Linux x86-64 node **#115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout base: `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`.
See `audit.json` for the fetched main revision, source-input comparison and
prior address-reference search. All 385 build/comparator input files are
SHA-256-bound in `measurements.json`. Two dependency inputs changed on fetched
main; `check_main.py` builds that pinned revision from a temporary source archive
and verifies the selected body, relocations, FDE and CIE still agree exactly.

## Bounded question and observations

Do the freshly compiled bridge field's CIE and FDE agree with the target after
its already-established code and parent-call bindings are rechecked?

| Target function VA | End VA (exclusive) | FDE VA / file offset | FDE bytes |
| --- | --- | --- | ---: |
| `0x293ece0` | `0x293ee0a` | `0xd70330` | 60 |
| `0x44f7d10` | `0x44f7e3a` | `0xec6494` | 60 |
| `0x5b684f0` | `0x5b6861a` | `0xfd4c84` | 60 |

These are ELF virtual addresses, not rebased analysis addresses. The shared CIE
is at VA/file offset `0xca6ed8`, 24 bytes, augmentation `zR`, code alignment 1,
data alignment -8, FDE pointer encoding `0x1b`. **No LSDA or personality is
referenced by these records**, in the target or rebuilt object. This establishes
absence for these three records only, not exception behavior of their callees.

The independently authored MIT Rust source is reused unchanged from
`../RE-011-node115-bridge-identity-batch-12/probe.rs` and `src/bridge`.
The existing parent-call/literal/child discriminators are rerun against the
hash-verified target, with the three candidate bodies withheld from the search
copy. The `finished` ELF symbol is exactly 298 bytes. Its section is named by the
single `R_X86_64_PC32` relocation in its object FDE, with zero symbol value and
addend. All three fresh bodies match their target copies after resolving the
three compiler-generated text relocations at offsets 33, 55 and 282. These
relocations bind the literal, string writer and pair writer; this rechecks
894 existing code bytes and does not claim new code coverage.

## Raw and normalized result

* Raw FDE equality: **0/3**. Each differs at offsets `4,5,6,8,9,10,11`.
* Normalized FDE equality: **3/3**, covering 180 record bytes with eight address
  bytes per record normalized. The other 52 bytes per FDE are retained exactly.
* Raw CIE equality: **1/1 unique CIE**, 24 bytes, used by all three records.
* Call-frame instructions and padding: **43/43 bytes per FDE** agree exactly.
* Range: **298 bytes in all three FDEs**, equal to the compiled symbol and body.
* The three `.eh_frame_hdr` entries resolve to the observed FDEs. This is a
  lookup check, not a rebuilt whole-header claim.

FDE offsets 4–7 encode the backward CIE delta and 8–11 encode the relocated
PC-relative function address. Both target bindings are validated before these
fields are zeroed for comparison. No length, range, augmentation, CFI or padding
bytes are masked. No CIE bytes are masked. `measurements.json` retains complete
raw records, file offsets, object relocation, body hashes, parent/call/literal
bindings and individual differing offsets. `raw-evidence.txt` also records GNU
readelf CFI decoding and objdump disassembly of the fresh object and first target
copy (display-only trailing whitespace removed). Original target bytes are never transplanted into build output.

Two separate fresh build directories produced byte-identical complete object
files. Replay rejects 33 controls: per function, CIE delta, PC start, range,
augmentation length, CFI opcode, padding and CIE data-alignment mutations, a
wrong expected function start, and three shifted text-relocation destinations.
In particular, the normalized address fields are not unconstrained masks.

## Reproduce

Run from repository root, on Linux x86-64 with the existing pinned toolchain:

```sh
python3 -B research/work-items/RE-001-i11364-w31-bridge-finished-field-unwind/replay.py
(cd research/work-items/RE-001-i11364-w31-bridge-finished-field-unwind && sha256sum -c MANIFEST.sha256)
```

The default replay archives the pinned base source commit and builds it twice offline and compares fresh measurements to the
committed JSON, then runs the pinned-main source-snapshot check. `--write`
explicitly regenerates base measurements; `check_main.py --write` regenerates
the fetched-main audit. Scratch objects and both pinned source snapshots
are created and removed under ignored `work/`. No captured or rebuilt binary is
executed. No network, services, signing or chain operations are used by replay.
Build jobs are limited to two. Existing Rust source and earlier packets are not
modified. Python bytecode writes are disabled.

Exact compiler options: rustc `+1.95.0 --edition=2021 --crate-type=rlib --emit=obj
-C opt-level=3 -C overflow-checks=yes -C codegen-units=1`, with the fresh bridge
rlib passed through `--extern` and its dependency directory through `-L`.
Cargo uses `+1.95.0 build --release --offline --locked --manifest-path
src/bridge/Cargo.toml --target-dir <fresh work directory>`.
Full command options and versions are retained in measurements: rustc 1.95.0
`59807616e` / LLVM 22.1.2; Cargo 1.95.0; Python 3.12.3; pyelftools 0.33;
GNU Binutils 2.42. `checks.txt` records actual outcomes and log hashes.

## Inferences, limits and next question

The address-field differences are explained by different record/code placement;
CFI equality needs no frame-pointer or instruction normalization. This is a
bounded unwind comparison of one source instantiation against three copies,
not three independently reconstructed implementations. Unwind equality alone
cannot identify a function; the fresh body and relocation bindings are required.

No complete bridge denominator, callee implementation closure, data/vtable
closure, original linker layout, whole-ELF equality, runtime unwinding or LSDA
coverage is established. Existing field-type and downstream-iterator unknowns
remain. Baseline/final full suite and catalogue integration belong to the
coordinator. This packet does not interpret inventory or literal-analysis
outputs and does not request a progress update. The next useful bridge question
is comparison of a matched owning serializer whose FDE carries an LSDA, including
its landing pads and action/type entries.

The original worker checkout b4f7409f014ac9fce9d13546c8becc295fb5b4ca and the public baseline ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf have identical Git trees under `src/`. The replay uses the public baseline so that a fresh clone can recover the same source inputs.
