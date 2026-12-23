# RE-010 #3919 — How do paired and singleton updates enter the exchange ledger vector?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Checked main 45bdeafe4ff102700e1fd6186ba8396f6b380345. MIT Rust, static analysis only.

## Scope and prior work

The exchange acceptance task remains valid on technical grounds. The local
RE-010-i3919-exchange-remaining-relocations README identifies #3919 as
Node #115 acceptance for exchange orchestration. PROGRESS reports 3/4
gates. The local ownership snapshot omits #3919, so issue authorship and
live status remain unverified. No hosting access used. The catalogue had
no exchange extent mismatches and neither FDE below was registered.
The seed catalogue has no inferred addresses.

RE-010-node115-exchange-{publish-event-pair,question-outcome,register-question}
recovered the callers. RE-010-i3919-exchange-event-append recovered a
different 178-byte singleton at 0x241b120. Its MIT layout and destructor
stand-ins inform events.rs. New here are the paired chain specialization
and a separate explicit cursor implementation for the longer singleton.
The single and reserve exports retain the standard singleton and shared
reserve codegen context. Only the paired body is proposed in candidates.json,
as rust-alloc under exchange. No first-party identity credit or gate change.

## Observations

Addresses are ELF VAs with exclusive ends. The FDE index gives records
0x13bf0ac and 0x13bf0fc. Replay decodes both complete bodies and checks
the six call instructions inside the indicated caller FDEs in offline.log.

* 0x5b6d600..0x5b6d74f receives 304 bytes from both publish wrappers.
  It compares words at offsets 0 and 152 with 2^63+4 and 2^63+3,
  sums the contributions for reserve, and writes at most two rows in
  order. Each row has stride 712, tag 7, a payload word and 144 copied
  bytes. The unwind edge calls 0x5b1b440. The mapped chain of two
  optional updates reproduces 315/335 raw and all 311 nonoperand bytes.
* 0x5b6ddf0..0x5b6deeb reserves end minus start, copies 168 bytes to
  stack, skips equal endpoints, otherwise writes tag 7 and copies 152
  bytes from +16. It advances start to one and commits vector length.
  Cleanup at 0x4e2aa80 sees the remaining range or the original range
  on reserve failure. The explicit Rust cursor matches extent and all
  seven operand locations. 194/251 raw and 190/223 nonoperand bytes
  agree. Endpoint registers and scheduling of the payload address and
  length store differ. No candidate for this partial body.

The update names, enum variants, ownership types and iterator formulation
are inferences. The fields model layout only. The cursor assumes a valid
one-slot range. The tests exercise the three valid cursors, a preexisting
row and all optional combinations with zero and spare capacity.
They run only the new Rust. No target execution or allocator failure test.

## Comparison and replay

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e). Run from the repository root.

```sh
p=research/work-items/RE-010-node115-m-exchange-a
python3 "$p/replay.py" >work/m-exchange-a.log && diff -u "$p/offline.log" work/m-exchange-a.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay uses two fresh work/ directories. Its build commands, with d the
temporary directory, are

```sh
rustc +1.95.0 --edition=2024 "$p/events.rs" --test -o "$d/tests"
"$d/tests" --test-threads=1
rustc +1.95.0 --edition=2024 "$p/events.rs" --crate-type=cdylib -O -Coverflow-checks=yes -Ccodegen-units=6 -Csave-temps --out-dir "$d"
readelf -Wr artifacts/node/115/hl-node | grep -E '064df508|064df4c0'
objdump -d --start-address=0x63f0a50 --stop-address=0x63f0a60 artifacts/node/115/hl-node
```

The last two inspection commands separately identified memcpy GLOB_DAT,
panic RELATIVE 0x1680cab and the unwind PLT entry. Replay checks object
relocation kinds 4/9, symbol fragments and addends -4. Only four-byte call
operands are normalized. It resolves each against the pinned destination
or slot and compares the entire result. It checks every single-byte
mutation changes the difference set and rejects truncation. pair.bin
contains the unlinked object function. Helper internals, linked placement,
GOT contents beyond the static observations, unwind metadata, whole ELF
and full exchange behavior remain outside the match.

Baseline make doctor ran. make verify verified signatures and imports,
then stopped at the preexisting tools/elf_index.py packet digest mismatch.
Full catalogue integration and gate review remain centralized.
