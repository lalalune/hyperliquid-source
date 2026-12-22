# RE-005 #3907 · Who owns the first tree when the second map fails?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bf0aa906413e5f939677e90712503e713629347f. ELF virtual addresses,
exclusive ends. Only [probe.rs](probe.rs) is built and run.

The supplied lalalune/hyperliquid-source #3907 remains valid for identity
(research/progress.json, serialization.identity false). Its 382-byte
prefix lead is stale. [Paired maps](../RE-005-node115-serialization-paired-maps/)
already compared 417/417 non-field bytes of the 453-byte second decoder,
bound both drops and identified signature rows. [Greeting hash](../RE-005-i3907-greeting-hash-decode-emulation/)
tested normal errors through height two. The new check follows both
paths into the same iterator, derives the live input and result words
and checks when nodes are freed through height three in independent Rust.
The target side is static throughout. No new function window or gate credit.

## Observations

[Replay](replay.py) checks eight indexed ranges against .eh_frame, the
call-site table and focused Capstone instruction slices. [Raw output](offline.log)
includes call bytes and control results. In the greeting path 0x582b5e6
calls 0x5ad0aa0. Its 0x5ad0b5f calls 0x4dc0330 with output at rsp+48.
Above 64 surviving rows the constructor passes output+8 to 0x5166d60.
That collector passes a two-word object and a separate count to
0x4cc7770, then stores the pair followed by count. The constructor
writes bit 63 alone at +0. The caller copies all 32 bytes to rsp before
calling 0x4de6040 at 0x5ad0b91 with separate output at rsp+40.

* Returned tag 1 takes the fallthrough at 0x5ad0bb4. NEG overflow
  identifies the tree. With non-null root the loop at 0x5ad0d50
  supplies RSI=rsp+40 and RDI=rsp+160.
* The LSDA at 0x3ef2dc covers the second call in [233,246) relative
  to 0x5ad0aa0. Its action-zero landing pad at +715 passes the saved
  map at rsp to 0x5b29190, then resumes via 0x63f0a50. In the destructor's
  own frame RSI=rsp+8 and RDI=rsp+80 at the iterator call.

Propagating the qword loads and stores on each non-null arm gives
identical input at RSI. Using inferred names, words 0–3 are
(1, 0, root, height), words 4–7 repeat them and word 8 is remaining
length. The two loops inspect only the first word at RDI. At 0x51dda90
the nonempty path decrements [RSI+64]. The first descent reads root
and height at +16 and +24. At 0x51ddd31 the result is three words
(node, level, slot). Exhaustion writes a zero first word at 0x51ddbbe.
The consumer can stop without reading stale result words.

## Inference and counterexamples

The bulk builder compares occupancy with 11. Child pointers begin at
+1024. On ascent 0x51ddca0 loads the parent index at +1020 and
0x51ddcbe compares it with parent occupancy at +1022. Exhausted
ancestors continue up. The zero-count path instead walks the final
parent chain at 0x51ddb80 and releases the root too. Both paths select
1024 for leaves and 1120 for internal nodes via GOT 0x64df4a0.

For a completely full tree this predicts a leaf free every twelfth
one-based next call, another internal free at each successive factor of
12 and the root on the final None. The Rust allocator records every
deallocation size without allocating in the hook. Replay compares all
events, retaining head and tail as step:size. Only explicit iteration
measures individual steps. A synthetic second read returning Err or
unwinding checks the entire ordered size sequence during cleanup.
The trailing 56-byte host unwind free is separately asserted and logged.

| Distinct rows | Inferred height | Node frees per mode |
| ---: | ---: | ---: |
| 143 | 1 | 13 |
| 1,727 | 2 | 157 |
| 20,735 | 3 | 1,885 |

Changing a 20-byte key to 24 bytes preserves the 96-byte tuple stride
with nine u64 value words but yields 1072/1168-byte nodes. Five separate
in-memory bit flips break the landing call, remaining-count placement,
loop condition, ascent size or parent index. The artifact stays untouched.

This does not establish source type names, a unique layout, pointer identity
among same-sized frees, partial-node schedules, target runtime unwinding,
or the full serialization denominator. The Rust values stand in for layout
only. The height-three schedule is conditional on full occupancy.

## Evidence and replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e). Inspection used GNU objdump 2.42. From the repository root
with work/index/node-115-fde.tsv present, run

    p=research/work-items/RE-005-node115-i3907-b
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/replay.py" > work/i3907-b.log && diff -u "$p/offline.log" work/i3907-b.log

The script invokes rustc +1.95.0 --edition=2021 -O on probe.rs with
-o inside a temporary directory under work/. No Cargo dependencies.
At base, make doctor ran and make verify verified signatures and imports
then stopped at the existing tools/elf_index.py packet digest mismatch.
Full catalogue and make checks remain centralized.
