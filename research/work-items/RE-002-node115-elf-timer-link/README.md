# RE-002 #3929 · Locate six timer polls from signed switch tables

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry base `775f121215acd3bd033eb30ddea65eb4a156d0e5`.
Can separate data and cleanup evidence place all the operands in the
[timer probe](../RE-002-node115-elf-timer-polls/README.md)?

## Evidence

Change types: non-ui

Proof of change: [Replay](replay.py) finds all six complete FDEs from
the independently compiled jump offsets and aligned i32 words in
`.rodata`. For each trial table VA T and first signed word D, the
candidate start is T + D minus the first object landing offset. Each
group of four uses a fresh base, including the second group of the
inline poll. The code checks all 40 entries, the complete FDE size and
then the full linked body and exception bytes. All addresses below
are ELF virtual addresses.

| FDE start | Table | LSDA | Before placement | After placement |
|---|---|---|---:|---:|
| 0x15d5cb0 | 0x4699e8 | 0x1823b0 | 855 | 955 |
| 0x15ebbe0 | 0x46a000 | 0x185078 | 855 | 955 |
| 0x2a90a50 | 0x603368 | 0x255d04 | 853 | 955 |
| 0x2c7f360 | 0x60af90 | 0x2708b4 | 853 | 955 |
| 0x2d4f8b0 | 0x610604 | 0x27bd0c | 704 | 784 |
| 0x5a2f760 | 0x938f64 | 0x3e3eac | 719 | 784 |

The base catalogue has no aligned entry for any of the six. Three
supersede unequal candidates, with the original negative records
and unplaced comparisons preserved. The other three add 2,694 bytes
beyond that set. All 5,388 bytes match after placement, with no masks.
The registry keeps the three Listener entries from the concurrent
[delay packet](../RE-012-node115-listen-bind-delay/README.md), whose body
digests equal these. Only the other three are credited to this packet.
The six LSDAs account for 440 additional bytes outside that total.

[Records](records.json) list each object field as byte offset, ELF
relocation kind, symbol or slot VA and signed addend. Replay applies
S + A − P to the zero fields of the compiled Rust bodies to generate
[linked.bin](linked.bin). It reads only the object metadata from the
earlier JSON. The six target bodies never supply the operands.

* Match nine external callee VAs to unique GOT slots via RELATIVE.
  The source roles follow the earlier timer comparison. The Arc pair
  also follows the order of the two Arc slow paths in the independent
  [delay drops](../RE-002-node115-tokio-delay-drops-link/README.md).
  The remaining PLT stub resolves through JUMP_SLOT to _Unwind_Resume.
* Select the first matched Sleep drop and first inner wait drop after
  each poll. The wait's two direct timer edges identify its timer.
  This predicts the order poll, Sleep, Timer, wait for all six groups.
* Pair ten address-ordered inner wait drops with the ten copies of
  each lu.rs location at 63:46, 75:5 and 74:57. Use the closest preceding
  core/time.rs 962:23 for the duration failure. There are eleven copies
  of that location. A separate failure at 0x158ea55 references a
  two-byte formatting program, the first core location and panic_fmt.
  Its format pointer supplies the anonymous formatting symbol.
* At 0x2d4f8b0 this predicts 0x2df7df0, 0x2dfec10, 0x6451458,
  0x6451470 and 0x644f678 for Sleep, Timer, the sleep call location,
  the wait resumption location and the duration failure respectively.

These placement rules were selected against this release. They test
a layout hypothesis on the same binary. They do not predict linker
order for a new build, establish original crate identities or reconstruct
all callees. No gate change. Next compare the four remaining wait
groups against the enclosing callers for evidence of inlining.

Test results: [Offline log](offline.log) covers two retained builds,
six FDEs, 150 independent field shifts, 40 switch mutations, duplicate
fields and six shortened boundaries.

Runtime logs: [Static replay and tests](offline.log) on Linux x86-64,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0.
No captured process ran.

## Reproduce

From the repository root, build both probe directories as described
in the [source packet](../RE-002-node115-elf-timer-polls/README.md).
Pass --write to the second replay to regenerate the linked outputs.

```bash
p=research/work-items/RE-002-node115-elf-timer-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/../RE-002-node115-elf-timer-polls/replay.py" work/elf-polls-{a,b}
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_elf_timer_link_115.py tests/test_elf_timer_polls_115.py
```
