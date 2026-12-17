# RE-011 #3918 · log cleanup before checkpoint reversal

Component evm. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 919ac62f2cd1a35ef03c5ece684aaa0485cb7653 started at the journal
cut. Independent MIT CheckpointOwner::revert_checkpoint now takes
all three saved words and drives the existing allocation-backed restore.
src/node115-transient-rollback-branches/reserve.rs changed from
bb06b9b57a3aa4b93d20cdb41bbf7de62c1831af542e3832ec75db7eab444317
to 6f9aa8776dd221602d2b5048eb0195a42ed3b5a1b067244fa56ae828f500477b.
Address-growth retains the live hash after historical replay.

## Reproduce

From root with work/ available and both locked Cargo trees cached.
Versions in offline.log. Only independent source and tests execute.

```bash
d=research/work-items/RE-011-node115-transient-rollback-branches/log-checkpoint-i3918
python3 "$d/replay.py" >work/log-owner.out
cmp work/log-owner.out "$d/offline.log"
bash "$d/history.sh"
```

## Static evidence

See offline.log for the FDE [0x29710e0,0x29712bc), selected Capstone
records, and four call-site entries. Text file offsets are ELF VA minus
4096. The CIE uses signed PC-relative LSDA encoding. The field at
0x115d6d9 points to 0x2461dc in the first LOAD. The table maps the
indirect call at 0x2971257 to 0x2971295. The cursor and remaining count
have advanced before that call. Cleanup decrements the count again,
exits at zero or calls 0x29ed2b0 for each pending row. Its own exceptional
edge reaches 0x29712b6. See log-drop-i3918 for the separate 57-byte
match and shared allocator slot. Checkpoint-images-i3918 records direct
callers 0x296eb7e and 0x296f08f and the ensuing tag dispatch.

CMP/ADC saturates depth at S+280. Checkpoint word zero cuts S+16
before ascending 80-byte log visits. Nonzero capacity issues a sized
release before the table+32 callback, including synthetic overflow to
zero bytes. Only normal completion reaches the unsigned third-word
cut at S+64, then journal word one at S+40. Names are inferences.

## Comparison and limits

Python uses pinned operands, the extra loop count, byte offsets and
call-site records. Compare ordered release requests, inline tail identity,
table and arguments, final owner lengths, error indices, delegated
visits and actual transient slot contents. Cases combine depth including
zero and maximum, 0..5 logs, oversized and equal cutoffs, eight failure
masks and a three-record journal with tag 10 between two tag-8 callbacks.
Two rustc -O builds each passed 30,720 cases (25,760 normal, 3,840
single and 1,120 double failures), including 10,304 restored slots.
Two LSDA corruptions and seven source mutations rejected. tests.log
records both focused crates and eight prior output comparisons.

Errors project landing paths into values. No native unwind, log table
implementation, allocator execution, invalid backing lengths, account
arm semantics or owner byte match claimed. No masks, registration or
full gate. Next connect the provider status decision and checkpoint
capture in 0x29837a0 to this owner.
