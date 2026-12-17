# RE-009 #3910 special snapshot builder capacity decision

Storage, part-storage-01. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on b7afab26968638c5f50e58fd5f8796fe725a398a plus this change.
The log pins the tested source, manifest and lockfile by digest.

## Gap and change

In src/node115-snapshot-selectors, lib.rs is independent no_std Rust with
no Cargo dependencies. Its dispatch identifies both SpecialBuilder entries
but advance_selector defers them. The explicit join, output and ring cleanup
helpers cannot answer what happens on this branch. input_only_driver.rs
and tests/adversarial_115.rs exercise earlier classifications, as does the
embedded smoke test. The RE-014 selector packet bounds its original prefix
comparison. This change adds Dispatch::special_capacity and an independent
probe of that continuation. It takes the producer output as input and leaves
the existing deferred behavior intact. New code is MIT.

## Observations in ELF virtual addresses

The seed catalogue is empty. The FDE TSV supplied leads. verify.py checks
the actual .eh_frame CIE encoding and PC-relative FDE initial PC and range,
then decodes all bytes of each of four extents and exports selected blocks
in offline.log. The two wrappers are registered. At the tested base none of
the twelve supplied unregistered leads has a covering window at entry.

* Both equality paths for 0x8000000000000001 select the special branch.
  The loads at 0x273bbb7 and 0x273bdc7 use +0x970 and +0x14e0 respectively.
  Calls at 0x273bbdd and 0x273bded reach 0x231ef30 and 0x231e880.
* At builder +0x94 the stack decreases by eight. RDI points to the old
  RSP+0x68. After three pushes and calls to 0x29fb190 or 0x29fa060 the
  stack is restored. The loop uses qwords at +0x68 and +0x78, leaving
  +0x70 unused in this slice.
* At +0xe0 SUB/JB guards even the load through RCX. Zero RSI also exits.
  LEA forms RSI+24 without reading it. ADD consumes [RSI+16] and JAE
  repeats only without unsigned carry. Carry loads RDI=0x642d728 and
  calls through 0x64df520 before UD2. Zero total reaches +0x110 directly.
  Otherwise +0x295 sets RDI to RSP+40 and calls 0x231e050 with
  RSI=0, RDX=total, RCX=8 and R8=80 before jumping to +0x110.

Head, remaining count, link, length, reserve, alignment, stride and overflow
location are inferred names. The observable claim covers address reads
and branch/call arguments only. The reader assumes valid bounded memory.
No claim about producer semantics, allocator success, panic target identity,
relocation closure, later copies, unwinding, database lifecycle or a complete
snapshot. No compiler byte match, normalization mask, registerable whole
window or gate change. Both 779-byte builders remain partial leads.

## Replay and test results

Run from checkout root on Linux AMD64 with Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7 and Rust 1.95.0. Preflight make doctor and make verify passed.
Only independent Rust runs. No captured execution or network inputs.

```sh
p=research/work-items/RE-009-node115-part-storage-01-proof
s=src/node115-snapshot-selectors
mkdir -p work
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml" --target-dir work/storage01
python3 "$p/verify.py" > work/storage01-replay.log
cmp "$p/offline.log" work/storage01-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

cargo.log records four passing tests. verify.py builds lib.rs and probe.rs
twice using rustc --edition=2021 at opt-level 0 and 3. A small interpreter
follows decoded instructions from +0xba, including actual branch targets,
carry and memory reads. Wrapper selection is checked separately against
the guard and direct calls. Each build matches 896 special cases plus
four adjacent selector controls, including finite cycles, null links,
count exhaustion, exact u64 maximum and carry. Mutating each decoded
ADD displacement from 16 to 24 in memory independently rejects 176 traces
per builder. The ELF stays unchanged. No performance, UI or device claim.
