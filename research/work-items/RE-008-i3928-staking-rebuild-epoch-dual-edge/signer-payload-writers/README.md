# RE-008 #3928 signer payload writer and Any dispatch

Base 8ad9f95e17d618c84ab440c58ea8ffa9a913eb4a.
Staking, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT static replay. Upstream Rust sysroot objects retain their licenses.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ar 2.42, Python 3.12.3,
pyelftools 0.33. From repository root with assertions enabled

```bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$p/signer-error-dispatch/replay.sh"
d=$p/signer-payload-writers
python3 -B "$d/check.py" >work/i3928/rechecked
cmp "$d/offline.log" work/i3928/rechecked
sha256sum -c "$d/MANIFEST.sha256"
```

Used --reuse-deps with the pinned signer-error-dispatch inputs. Both
ThinLTO archives at threshold 160 had SHA-256
7fe283517b74834dc7506410bdce52c37e5a0fd3e9b5dc97fbec2a4b47dbeea7.
Runtime logs: offline.log records ELF VAs, object bytes, relocations,
placed and original bytes and parsed FDEs. No captured execution.

Proof of change: signer-payload-dispatch placed three addresses without
checking the referenced contents. The 48-byte Write table at 0x64c30f8
and 32-byte Any table at 0x64c4120 share the same String destructor
at 0x5c74660. Both encode size 24 and alignment 8. The other Any table
at 0x64c3e20 has size 16, alignment 8 and a null drop slot. All 112
bytes match raw. Seven absolute relocations correspond to exactly seven
target RELATIVE cells and six distinct functions. Two type_id methods
reference 16-byte objects at 0x454c30 and 0x4503e0. Whole-section
comparison was inapplicable because both are interior symbols in
.rodata.cst16. Both slices match and swapped identifiers fail.

The write_fmt reference returns to the same Write table. write_str and
write_char both call the cold reserve section at 0x5c7f850. This is
a section reference, checked against the complete 130-byte target FDE.
Across seven distinct bodies zero agree raw (544/580 bytes), seven
agree after signed 32-bit placement with -4 addends (580/580, no mask).
Each field moved by one byte fails. The inherited comparator rejects
truncation and a single bit flip at each byte of every placed body and
data object. One imported memcpy GLOB_DAT is resolved by symbol only.

Repository verification reported an unrelated packet digest mismatch
for ../../../src/exchange/src/perp_trade_limits.rs. No exchange edits.
No new staking window or gate. Shared prebuilt dependencies only.
Runtime path selection, formatter, allocation and whole ELF remain open.
Next compare finish_grow at 0x5c8b9f0 and the error edge at 0x141e264.
