# RE-005 #3907 · Gossip bincode sizing and emission on #115

Can the same Rust source recover both writer modes and close the remaining
displacements in the RPC family? Base main 45bdeafe4ff102700e1fd6186ba8396f6b380345.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Static offline comparison only. Only the new Rust tests execute.

## Issue assessment and delta

[Lalalune #3907](https://github.com/lalalune/hyperliquid-source/issues/3907)
is valid as a serialization identity task, with stale individual examples.
This assessment uses local issue evidence, without a hosting API. See
RE-005-i3907-greeting-writer-rebuild-attempt and RE-005-i3907-tcp-greeting-writer.
The latter's 0x2cd8270 already has 248/248 on main. The progress catalogue
reports 3/4 for serialization and no serialization extent mismatch.
The seed catalogue is empty. Exact first-party serialization rows already
cover the adjacent primitives. I selected partial first-party CODE in their
gossip wire callers, preserving their existing node-runtime registry ownership.
These are replacements only. No new extent, gate or shared source changes.

RE-005-node115-transport-runtime-logic-wave3-byte-matches established these
seven layouts and non-relocation matches using three different builds.
The MIT packet informed the error ABI, variant order and reserve instantiations.
Wave9 consolidation and RE-012-i3927-node-runtime-{relocations-wave2,peer-relocations}
supply current baselines. New work combines the encoders in one independently
written Rust unit, implements both integer sinks, links the status calls to the
new status bodies, and places all 91 code fields. The raw comparison improves
from 2670 to 3003 of 3003 bytes (+333). No masks. See offline.log for each
FDE, raw counts, SHA-256 and every field offset and destination. candidates.json
retains IDs and historical labels for coordinator replacement in fp-node-runtime.

## Observations and interpretation

The FDE index locates each record. Replay checks the .eh_frame CIE reference,
PC-relative initial location and range in the authenticated image. The peer
caller at 0x58273a7 inside 0x58272e0 steps 24 bytes. Peer 0x5aaa630 emits tag
zero, four octets, one flag and an integer. The request pair 0x5aaa740 and
0x5aaab70 only emits two words for tag zero. Status 0x5aa9710 and 0x5aa9850
write four words then a presence byte and conditional fifth word. The optional
word must be borrowed through the presence write to reproduce load ordering.
The response pair 0x5aaac40 and 0x5aaa810 dispatches three alternatives.
The error subdispatch has seven entries, with two words on 1, 5 and 6.
Names and nominal types are interpretations. Tests check both sinks against
explicit wire bytes including 250/251, 65535/65536 and 2^32. The marker
thresholds and little endian stores are visible at 0x5822910.

The source inputs to placement are ET_REL sections and symbols. PC32, PLT32
and GOTPCREL use destination minus field VA minus four. No measured instruction
bytes supply displacements. The registered helper map in replay.py is a link
assumption checked by final comparison. Count/Bytes respectively use u32
0x58220e0/0x5821f30 and word 0x5822b90/0x5822910 (RE-005-i3907-scalar-encoder-emulation),
tree 0x52014f0/0x5200490, deque 0x5826f50/0x58272e0 and pair
0x4fb64c0/0x4fb65f0 (see corresponding registered FDEs in docs/PROGRESS.md).
The reserve specialization is 0x5963a10 as in RE-005-fixed20-record-encoder-115.
The independent 0x581dc30 sizing loop supplies literal addresses by value,
and the 32-byte sizing leaf 0x5822370 supplies the overflow location and GOT.
For each response the seven object table relocations predict seven local case
offsets. Exactly one aligned .rodata base satisfies all seven relative entries.
The resulting tables at 0x939f0c and 0x939ef0 are external evidence only.

The three nested block, queue and tree destinations are opaque error-returning
boundaries in the model. Their inputs are layout surrogates. black_box keeps
out-of-line result paths observable. The failure test checks propagation of
the injected error. Reserve instantiations keep a shared alloc helper.
The raw match concerns placed code only. It does not rebuild the callees,
original panic metadata, unwind programs, global link, or full network behavior.

## Root replay

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU objdump 2.42 for inspection,
rustc 1.95.0 (59807616e). No Cargo dependencies.

```sh
p=research/work-items/RE-005-node115-m-serialization-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -u "$p/replay.py"
```

Replay runs rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes
-Crelocation-model=pie -Clto=off -Ccodegen-units=1 on wire.rs with
--crate-type=rlib --emit=obj and separately --test in temporary work/.
It compares linked.bin and candidates.json, flips the first opcode of each
body and one bit per relocation in memory, and runs three Rust tests.
The initial recording used python3 -u "$p/replay.py" --record > work/msa/log
and copied that log to offline.log. make doctor completed. make verify passed
artifact and import checks then stopped at the preexisting tools/elf_index.py
packet digest mismatch. Full catalogue integration remains centralized.

For replay after registration, `unplaced.json` preserves the seven original
rows from `research/byte-windows/fp-node-runtime.json` at
`eb77703b648a6d53a7670e4d15cf927a2db0b661`. Each retained Rust body is
still hash-checked before measuring the pre-placement comparison.
