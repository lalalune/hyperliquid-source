# RE-005 #3912 · Does the pct spill order change the key write?

Action-wire, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 03c00b37968f39fc89568cf6ca52bbfb02188d0a.
Static ELF VAs. No execution or new registration.

## Evidence and comparison

The parent aligned branches but left ten residual instructions. Replay
checks effects from +1080 in the 0x46d4190 FDE through the +1145 branch
and its out-of-line opening reserve at +2275 through +2307. It uses
the parent's full two-sided 83-branch and 61-operand checks and walks
the changed instructions in each linked writer. The alignment NOP at
+1358 remains outside the slice.

At +944 and +978 the caller saved payload and serializer at rsp+24
and rsp+16. The empty-indent edge at +983 and loop exit at +1047 both
reach +1080 with r12 equal to Vec length (stores +967 and +1038).
When full, #115 passes the loaded capacity in rsi. Rust copies r12
on that edge. Equality makes the five reserve arguments identical.
Both reload length and buffer after growth. With spare capacity, the
different rsi is overwritten by the pct address before use. Both write
0x22, advance length and call escape with three bytes. Rust restores
rbx/rbp before the store, #115 after escape. Neither reload changes
the closing comparison flags. Both successors correspond.

The log includes complete slice bytes, FDEs, hashes and symbolic
results. The comparison requires identical ordered effects and exit
expressions, with fresh shared symbols for corresponding call results.
It assumes valid disjoint Vec and spill storage, SysV preserved registers
and matching normal helper contracts. Volatile registers after calls
are placeholders. No equivalence claim for their concrete values,
allocation failure, unwinding, the entire writer or the ELF. See
../writer-growth and ../escape-bindings for independent helper checks.
The 2667 and 2670 byte extents remain different. No masks or gate.

## Reproduce

Use the two ordinary builds described in ../asset-decimal with the
parent locked offline rustc 1.95.0 ThinLTO profile, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33 (here on PYTHONPATH via work/esc-libs).
From root run

```sh
q=research/work-items/RE-005-i3912-pretty-trailing-stop/pct-transfer
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
```

Both builds agree. Ten single-bit changes to the branch, quote, length,
spill addresses, reserve argument and call targets were rejected by the
slice alone. Next check the final struct end call and indentation guard.
