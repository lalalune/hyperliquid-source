# RE-010 #3924 • Freeze check residue: Spot tag test traced to MIR

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Target: the shared first admission pass, ELF FDE [0x2c202b0, 0x2c206ab),
1019 bytes. Static analysis and synthetic Rust only. This packet
**narrows** the residue of the freeze-switch candidate (1017 bytes, raw
unequal). It registers no window, matches no bytes and requests no gate.
The window `node115-fp-action-dispatch-check-frozen-2c202b0` is already
registered as an extent mismatch. This packet does not change it.

## Replay from repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/freeze-probe
python3 -B "$q/probe.py" > "$q/offline.log.new"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

offline.log is the stdout of probe.py preceded by the command line.
Needs rustc 1.95.0 (LLVM 22), Capstone 5, pyelftools and an llc for the
same LLVM major (LLVM_LLC, llc-22 or /usr/lib/llvm-22/bin/llc). Step 3
sets RUSTC_BOOTSTRAP=1 to use `-Zmir-enable-passes` and `-Zdump-mir`.
That build is a diagnostic. It is not a proposed source build.
Two runs gave the same probe.json (sha256 b246b1d4…).

## Observations (offline.log, probe.json)

1. The freeze-switch base candidate differs from the target in 15
   instruction hunks with RIP, branch and call immediates normalized:
   5 unresolved relocation operands (0x20e, 0x252, 0x290, 0x353, 0x3dd),
   2 padding NOP encodings (0xb7, 0x13c), 4 scheduling hunks (the
   `lea [r14+0x90]` spill at 0x3e and `mov r13, rsi` at 0x263 sit one
   instruction later or earlier), 3 iterator block placement hunks (the
   first-leaf descent remainder block, target 0x3ab..0x3bd, is out of
   line at the end of the target but inline at rust 0xd5) and 1 Spot
   tag test (target 0x268 `cmp rax, 1; jne`, rust `test al, 1; je`).
   The tag test accounts for the 2-byte size gap.
2. 20 alternative loop bodies (variants.json): inner match orders,
   wildcard arms, if-let, let-else, guards, `continue` arms, `any`,
   `copied`, `while let`, `try_for_each` and four cross-crate
   `Market::spot` helpers. 15 of them compile to the byte-identical base
   body (sha256 d8590fd7…). The other 5 (flat, flat3, ref, guard,
   iflets) are 21 to 41 hunks away. No variant produces `cmp rax, 1`
   at the Spot test.
3. IR probe. The optimized IR holds one `trunc nuw i64 %key… to i1`
   for the Spot test. Replacing it with `icmp eq i64 %key…, 1` and
   lowering both with llc-22 gives 15 → 14 hunks. The removed hunk is
   the tag test. The llc output then has `cmp rax, 1` like the target.
4. MIR probe. Before UnreachableEnumBranching the inner Market switch
   of the `wild` variant is `[1: bb9, otherwise: bb8]`. After it, it is
   `[1: bb9, 0: bb8, otherwise: bb2]` (unreachable). rustc 1.95 lowers a
   `[0, 1, unreachable]` switch to `trunc nuw` and a one-value switch to
   `icmp eq`. With the pass disabled the `wild` build has `cmp rax, 1`
   and 14 hunks, the same remaining set as step 3.

## Inference

The target source reaches LLVM with a one-value Market switch and a
reachable `otherwise` edge. In rustc 1.95
(compiler/rustc_mir_transform/src/unreachable_enum_branching.rs) the pass
only rewrites a switch whose block ends with
`_x = discriminant(place)` of an enum type, and it fires for every
two-variant shape tried here. So the target must differ in the matched
type or in what precedes the switch. Candidates: a Market type with a
third inhabited variant that does not change the outer niche start
(the `sub 2` key decode must remain), a fieldless kind compared with
`==`, or a statement between the discriminant read and the switch.

## Unknowns and next step

The source construct is still unidentified. The scheduling and block
placement hunks are not explained. They did not move under any source
variant. Next, change the Market model in a copy of native.rs (kind
enum plus index, derived PartialEq compare, third variant) and check
that the 0x60a730 switch table and the `sub 2` decode still match.
