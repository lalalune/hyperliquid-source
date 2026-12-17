# RE-010 #3914 · Why the partial named erase differed in ten bytes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Full named-erase FDE `[0x3be79a0,0x3be7e79)`. This experiment
does not register an additional window or change either old candidate.

## Observation

The [partial](../RE-010-node115-agent-erase-partial/) candidate's
ten differences all occur in the fifteen bytes at `+0x387..+0x396`
(end exclusive). The selected deadline is a 12-byte value. In the
captured function and [identity](../RE-010-node115-agent-erase-identity/)
candidate the copy order is as follows.

```asm
mov rcx,QWORD PTR [rax]
mov QWORD PTR [rsp+0x34],rcx
mov eax,DWORD PTR [rax+8]
mov DWORD PTR [rsp+0x3c],eax
```

The partial candidate copies the same two fields in reverse order.

```asm
mov ecx,DWORD PTR [rax+8]
mov DWORD PTR [rsp+0x3c],ecx
mov rax,QWORD PTR [rax]
mov QWORD PTR [rsp+0x34],rax
```

## Controlled rebuild

[verify.py](verify.py) copies the partial harness into a temporary
directory. It puts the original checked-add expression in the existing
utility crate and gives that crate the same chrono dependency as the
tracker. The existing duration conversion, checked nanosecond conversion,
fallback to `NaiveDateTime::MAX`, set creation, Cargo release profile,
IndexMap version and other callers are held fixed. Within this common
build the only source difference is the following statement choice.

```rust
// local
let until = hl_l1s_agerase_util::deadline(now, 6.0);
set.insert((agent.address, until));

// direct
set.insert((agent.address, hl_l1s_agerase_util::deadline(now, 6.0)));
```

| Variant | First load | Equal unmasked bytes | Differences |
| --- | --- | ---: | --- |
| Local | 4 bytes at +8 | 1,131 / 1,141 | 903, 904, 906–910, 912, 913, 917 |
| Direct | 8 bytes at +0 | 1,141 / 1,141 | none |

The local result reproduces the complete partial body outside its
25 relocation fields. Direct insertion reproduces the independent
identity candidate on all unmasked bytes. The statement choice with
this helper arrangement is sufficient to change the copy order.
This does not identify unique original source text or generalize to
other crate boundaries. The original partial capture keeps its ten
differences and negative result.

## Reproduction

```
python3 -B research/work-items/RE-010-node115-agent-erase-copy-order/verify.py
```

The verifier builds each variant twice with Rust 1.95.0 offline and
locked, using two independent target directories. It checks the pinned
target and both archived reports and bodies, compares the complete
functions, and checks all 25 references through the
[existing link verifier](../RE-010-node115-agent-erase-partial/erase_links.py).
Each variant must reject a real sibling redirection and fifty displaced
fields. Flipping each of the fifteen copy bytes in the direct candidate
must introduce exactly that difference. No target or probe is executed.

[records.json](records.json) retains the stable checks.
[offline.log](offline.log) includes both live body digests at each of
two source roots. Raw links can vary with the checkout location.
`--write` saves live bodies and detailed comparisons under
`work/agent-erase-copy-order/` and regenerates this packet's report.
No caller, callee body or runtime behavior is established by this check.
