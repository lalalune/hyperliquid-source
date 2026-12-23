# RE-011 #3917 · Predicting the validator-set decision call fields

Linux x86-64 #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and registry base `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Change types: non-ui. This packet adds the static verifier, raw output,
these findings and their manifest. No changes to Rust, registry or gates.

## Observations

Can we predict all references at 0x3f0e920..0x3f0eb08 without using that
wrapper to assign destinations? The registered epoch comparison has 473/488
raw and four relocation fields. The [linked decision build](../RE-010-i3917-bridge-linked-decisions/)
has 463/488 linked and 460/460 outside seven fields. That comparison
checked a supplied edge list. Here the same MIT Rust recipe including
src/bridge/src/vote_decision.rs yields an ET_REL section with zero
placeholders, 461/488 raw. All 27 differing bytes are explained by seven
independently predicted signed displacements. These three baselines
represent different stages or probes and remain separate.

* State calls at 0x44d80c1 and 0x44d7df5 select the epoch and withdrawal
  wrappers. The withdrawal specialization matches 590/590 bytes outside
  its seven fields. Six references share the exact compiler symbols,
  relocation kinds and addends with epoch. Only the first call differs
  in symbol. Reading the six withdrawal bindings gives the placements
  below. The 139-byte NoVoter cleanup independently reaches the second
  iterator at +118. The two GOT slots carry RELATIVE addends 0x635de30
  and 0x1680cab. The PLT jump reaches the named _Unwind_Resume JUMP_SLOT.
* The epoch tracker's first 237 compiler bytes before any relocation
  occur once in .text. The FDE at that occurrence spans 3035 bytes
  and matches all 2911 outside 31 RELA fields. Its source symbol embeds
  an address but the verifier never parses that name for placement.
* For each epoch field P the verifier compares the signed value
  S − 4 − P directly, using the slot VA for GOTPCREL and the local
  entry or PLT VA for PLT32. No machine code is rewritten. The log
  gives compiler hex, RELA, differences, target hashes and predictions.

| Field offset | Compiler role | Predicted S | Little-endian bytes |
|---|---|---|---|
| 0x33 | epoch tracker | 0x368b9d0 | 79d077ff |
| 0xe1 | sdallocx slot | 0x64df4a0 | 9b0a5d02 |
| 0x117 | first dying_next | 0x3911120 | e526a0ff |
| 0x1a7 | second dying_next | 0x3909ff0 | 25b59fff |
| 0x1d6 | second map cleanup | 0x3f46120 | 26760300 |
| 0x1de | resume PLT | 0x63f0a50 | 4e1f4e02 |
| 0x1e4 | cleanup panic slot | 0x64df4c0 | b8095d02 |

Assuming adjacent records in compiler order, subtracting the compiler
lengths from the withdrawal FDE and LSDA addresses predicts 0x1271d80
and 0x310cec. All 68 FDE bytes agree including the CIE distance to
0x103d604 and the two PC32 fields for text and LSDA. All 40 exception
bytes agree. The direct CFG with call fallthrough and LSDA landing roots
+461 and +482 visits 105/105 instructions. This checks static structure,
without asserting runtime reachability or unwinder behavior.

## Scope and limits

Candidate for placement review on the existing epoch row only. The
488/488 accounting assumes shared symbol placements in these two paths.
It does not establish a raw-equal linked build. The tracker internals,
iterator implementations, GOT providers and personality remain separate
obligations. Next resolve the tracker's count call at 0x368c01e and
the [880 versus 889 byte counter](../RE-010-i3917-bridge-epoch-counts/).

At the base the 323 bridge implementations have 327626 bytes,
131 raw-equal rows, 16384 relocation bytes and 14677 raw differences.
Joining both endpoints of the 365 mapped leads against all windows
gives 212 bridge implementations, 61 bridge dependencies, 58 elsewhere
and 34 absent. Another 111 bridge implementations lie outside those
leads. All 16 supplied starts lack comparisons there. Bracketing alone
cannot assign them, for example 0x3691e10 supplies l1_vote_tracker to
0x3f0e380. Of the independent 31 Location and companion bodies both
stats twins 0x5afedf0 and 0x5aff7c0 still lack comparisons. These sets
do not bound the module. Identity remains false at 3/4 gates.

## Test results and offline replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32 and rustc +1.95.0.
The existing locked cargo build runs offline with two jobs, release
ThinLTO and 16 codegen units. The verifier retains objects with
-Csave-temps under ignored work/. It never runs either ELF. The first
offline build lacked anyhow 1.0.105. A locked cargo +1.95.0 fetch
against the copied RE-005-node115-error-drop-glue/candidate manifest
supplied it. The build warns about unused fields s and x.

```sh
p=research/work-items/RE-011-node115-close23-bridge-proof
python3 -B "$p/placement.py" >work/c23replay.log
cmp "$p/offline.log" work/c23replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: fresh builds reproduce the log. One-bit changes to
the actual tracker call displacement and opcode fail independently.
Assigning the second iterator to the first field fails at +0x117.
make doctor passed. Before any changes make verify failed in
tools/verify_packets.py on an unrelated packet digest mismatch for
src/node115-agent-erase-state/nonce.rs. Validation here is isolated.
