RE-002 (issue 3929): rmp-serde sequence serializers over recovered layouts
=========================================================================

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Static analysis only. The captured node was not executed.

**Question.** Which uncompared functions are `collect_seq` (and the tuple writers it uses) of rmp-serde 1.3.0 over
maps, pair lists, rings and sets, and which source form gives the 2,120-byte map variant that
`RE-005-node115-wave20-rmp-serde-b-census` lists as not reproduced (its "Negative results")?

**Result.** One harness of unmodified serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14 reproduces 95 functions
(102,135 bytes) outside relocation fields. It registers 91 of them; four were already registered by other packets
(`0x4ecced0`, `0x531f560`, `0x531fff0`, `0x5321a20`). 36 distinct compiled bodies cover the 95; 59 of them reuse a body for another
target copy. 96,858 bytes are raw-equal; the rest lie in relocation fields. All are dependency code
(`vendored-crates`), not first-party credit.

Observations (`offline.log`)
- The map iterator has to be a struct around an enum of the ring and tree iterators. With a generic `Either` instead
  (`--control either`) 58 of the 95 functions agree and none of the 18 with 2,120 bytes.
- With one codegen unit per crate (`--control one-unit`) no function agrees. The match depends on how rustc splits
  `rmp::encode` and `rmp_serde::encode` into units.

Inferences
- The 2,120-byte form contains the pair writer for both output types. The 1,451-byte form calls
  `(T0, T1)::serialize` for the buffered output. In exploratory builds that are not part of the log, the first form
  came from maps that are only direct fields and the second from maps that also occur inside another sequence. That
  suggests which target maps are nested. No type was named from it.

Limits
- Element types are layout stand-ins (size, alignment, by-value or by-reference use). The packet does not say which
  node type a window serializes.
- Relocation fields are masked and recorded, not predicted. Within a window every source symbol must resolve to one
  address. Of 838 direct calls, 272 reach a function with the size of the compiled callee; the others mostly reach
  element writers of the real types, or helpers compiled to another size.
- Equal code at several addresses is not proof of separate source instances.

Reproduce from the repository root:

    python3 research/work-items/RE-002-i3929-rmp-seq-layouts/verify.py
    python3 research/work-items/RE-002-i3929-rmp-seq-layouts/verify.py --build /new/empty/dir

The second command needs rustc 1.95.0 and the locked crates. `offline.log` has the output of the recorded build, a second
build, the two controls and a build from another checkout path. The three full builds give the same 95 functions.

Next: pair lists over `Vec<(K, V)>`, sets of integers and nested value sequences of the same serializer.
