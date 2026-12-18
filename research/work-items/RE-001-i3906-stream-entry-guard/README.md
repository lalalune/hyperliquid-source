# A second string-bearing variant changes the stream cleanup branch

RE-001 / foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [stream inventory](../RE-015-node115-phase2-descriptor-emission/README.md) identifies 0x474d890 as a collector. Its call at 0x474daca and the call at 0x474d869 in 0x474d690 both pass RSP+8 to 0x474e050. The guard reads pointer and length at +8 and +16. Capacity is at +0. Both normal and exceptional exits release capacity times 88 through slot 0x64df4a0 relocated to 0x635de30.

## Two levels of cleanup

LSDA 0x34cd70 covers [16,24) and selects +58. The protected call enters 0x474df40. Its LSDA at 0x34cd24 covers [52,57) and selects +121. The loop calls 0x474de20 for a nested vector. If this call unwinds, remaining entries pass through 0x474dc90. Both paths resume through 0x63f0a50. The final cleanup panic reference uses slot 0x64df4c0.

The model extends the [80-byte record experiment](../RE-015-i3921-descriptor-record/README.md) by one word and gives the first variant owned string storage. Removing that storage changes only byte +82 in the loop. The zero branch at +81 advances to +89 for the string case. In the control it returns to +57 and skips that release. The independent single-entry model also reproduces the [registered fallback](../RE-002-node115-zforks-wave3-byte-matches/README.md) outside both fields, including the same vector destination.

Only the guard and loop receive credit. The model of the nested vector emits 192 bytes versus 277 in the target. The original row type remains open. Next isolate its tag dispatch before attempting a vector registration.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-001-i3906-stream-entry-guard/verify.py
    PYTHONPATH=tests python3 -m unittest test_stream_entry_guard_115

Compare stdout with offline.log. Two complete FDEs match 220/256 raw and 220/220 outside nine four-byte fields. Replay checks destinations and bit mutations at every byte. No captured code runs.
