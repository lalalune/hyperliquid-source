# RE-008 #3928 · Which signer comparisons can shift equal rows?

Staking, Linux x86-64 node #115. SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and Rust reference bae714f0dac9e81dcdde1b2c2547727bd4796765.
Static ELF VAs. Uses the parent MIT Rust signer projection and Rust
1.95.0 sysroot. No target execution or new production dependencies.

## Replay

Run from the repository root with assertions enabled. The allocation
script records input hashes and versions, compiles twice using ThinLTO
without linking, and checks the logs agree. Capstone decodes only
0x436ca80..0x436cb81. See offline.log for bytes and reached instructions.

    make fde-index
    q=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-insertion-calls
    bash "$q/../signer-sort-allocation/replay.sh" "$q/calls.py" >work/short-calls.log
    cmp "$q/offline.log" work/short-calls.log
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence and interpretation

The insertion-frame comparison resolves the GOT load. This packet
follows it through the two loops. The target caller at 0x3bcbaad sets
offset one for lengths 2 through 20. The load at 0x436cac7 puts
memcmp@GLIBC_2.2.5 slot 0x64dfb50 in rbp. Assuming SysV preservation,
both register calls have this single source and edx = 20 on every
incoming path. The payload travels with the key in two 16-byte moves.

* At 0x436cb13, compare r12 with r12-32. A nonnegative result branches
  to 0x436caf9, advancing to the next row without moving this one.
* After saving the candidate at rsp+16 and shifting a predecessor,
  0x436cb6d compares the saved key with r15+rbx-64. Only a negative
  result repeats the shift at 0x436cb40. Equality places the candidate
  after its equal predecessor via 0x436cae3. Thus equal keys retain
  projection order ahead of deduplication.

The first walk required identical rbp on both edges into 0x436caa6.
The early exit bypasses the load. The revised join retains a slot or
length only on agreement and requires exact stack agreement. Of 71
instructions, 70 are reachable structurally. Padding at 0x436cada is
skipped. FDE 0xea29d8 gives the observed CFA depth at every reached
instruction and all six saved slots at both calls (rsp+112). The
invalid offset edge to ud2 at 0x436cb7f has rsp+8 and restored rules.
Changing the load, either length, either signed branch, the first stack
increment or the final register restore fails validation.

## Limits

Uses the 16-unit probe to retain the 354-byte caller. Text remains
257/257 after one target-derived GOT placement, no masks. Its terminal
88-byte frame still fails exact comparison. The walk uses the target
84-byte record reproduced separately with four probe units. No duplicate
registration, runtime libc or panic behavior, general CFI interpreter
or full gate claimed. Next compare the ring shrink helper reached after
deduplication, where the parent reports 357 versus 334 bytes.
