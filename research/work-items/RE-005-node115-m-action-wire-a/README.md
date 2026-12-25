# RE-005 #3912 · trailingStop pretty JSON

Can a two-case payload enum and ordinary optional price produce a complete
equal-size Rust body for the last action-wire extent mismatch, and which
edges and operands survive that choice?

Base 45bdeafe4ff102700e1fd6186ba8396f6b380345, Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The local RE-005 queue and action-wire catalogue support this subtask.
Issue attribution and live status were unavailable offline. The seed
catalogue has no inferred addresses. No progress gate changes.

## Reproduction from repository root

```sh
p=research/work-items/RE-005-node115-m-action-wire-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

The script contains the exact offline build flags and input paths. It uses
two Cargo jobs, the existing locked harness, vendored serde 1.0.229 and
serde_json 1.0.154, and reuses the project's pretty-force-epoch and
pretty-trailing-stop profiles and census readers. The driver adapts the
latter MIT packet's Rust harness, replacing its boolean plus separate
string with a repr(u8) payload enum and its price adapter with Option.
Only independent build products run. Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32, rustc and cargo 1.95.0. Temporary paths vary.
The final checker verifies the stored object body, report and candidate.
To regenerate those files add --record to its invocation.

## Observations

The direct call at 0x36b1558 in 0x36aef70 targets 0x46d4190. Caller
inspection checks the Action, TrailingStopOrder, type and trailingStop
slices. Node FDE 0xef5cd4 covers [0x46d4190,0x46d4bfb). The previous
registered Rust extent was 2670. The earlier borrowed Option negative
control already had length 2667. New here are the actual enum build,
full object comparison for that model, branch and binding checks,
and executable synthetic wire cases. Equal length alone adds no proof
of equivalence.

The tag comparison at +834 takes zero to the inline pct path and the
other arm forwards pointer and length at +0x10 and +0x18 to the px
writer. The node tests the optional field at +0x38 using signed overflow
of zero minus the first word. Only the sign-bit-only value reaches the
null literal at +1583. The Rust model infers valid variants and optional
strings. Its test checks offsets, both keys, escaped text, missing,
empty and quoted prices, maximum asset and every initial buffer capacity
through expected output length. These cases exercise reconstructed
code only. Invalid discriminants and upstream validation remain unknown.

The two 2667-byte bodies have 1534 equal raw bytes. No target masks.
The report lists every unequal offset and ELF relocation. Only the
object-to-own-linked check allows the 61 RELA fields. Independent
decodes and the prior binding reader verify ordered literals, helper
roles, memcpy and diagnostic references. 25 fields move. Local jumps
compare by mnemonic and ordinal of the next boundary and destination
in the sorted set of entries, jump targets and post-jump addresses.
All 83 agree. This does not prove register contents or helper identity.
The node loads capacity at +1080 while Rust compares memory and moves
spills. Rust hoists the writer load at +1548 into r14 before testing
activation. The node loads rbx separately on either path. See offline.log
for bytes and mutation controls. Linked addresses, helper bodies, unwind
equivalence and whole ELF remain open.

candidate.json is a coordinator-only raw comparison replacement for the
same ID, never an additional interval. No relocation credit requested.
make doctor ran. make verify passed imports then stopped at the existing
tools/elf_index.py packet digest mismatch. No shared files changed.

## Independent replay in another checkout

The original raw symbols remain in `comparison.json`. The replay keeps the
new raw report in `work/m-action-wire-a-rebuilt.json`. For comparison of
the reports only, symbol names omit Rust's crate hash, LLVM's numeric
suffix and the hash in anonymous local labels. This has no effect on
comparison of code bytes, addresses, relocation sites or callee roles.
