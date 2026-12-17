# RE-002 #3929: arena-index callback ABI and state selection

Component: elf / RR04 data and executable integration. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `85d9c51990ca542b2716e92d5b84d0080d3c8ce3`.
Latest-main overlap check: `a3b36188d87ce1d2586de20425b261b58850664f`,
fetched once; no merge, rebase, checkout or target execution.

## Missing proof resolved

The prior [control-tree packet](../RE-002-i3929-elf-ownership-jemalloc-ctl/)
identified all 69 RR04 residual edges but left the three state-dependent
arena callbacks conditional on unknown state. This packet establishes their
index predicates, state-slot mapping, flag gate and callback ABI. It does
not re-claim ownership of the 69 edges.

| Path | Parent +24 relocation | Descriptor +8 callback | Callback FDE | Returned node |
| --- | --- | --- | --- | --- |
| arena | 0x64da658 → 0x64de040 | 0x6379270 | [0x6379270,0x637930b) | 0x64de060 |
| experimental.arenas | 0x64da788 → 0x64da890 | 0x6379810 | [0x6379810,0x63798ee) | 0x64da8a0 |
| stats.arenas | 0x64dac20 → 0x64db8a0 | 0x63798f0 | [0x63798f0,0x63799ce) | 0x64db8c0 |

All addresses are original ELF VAs. Both edges in each row are
R_X86_64_RELATIVE (type 8); runtime pointers are load-base + addend.
The records preserve raw RELA bytes/file offsets, raw parent/named node
records, exact FDE offsets, all 599 callback bytes/hashes, all direct calls,
all branch edges and RIP-relative references. Each callback decodes fully,
has one return, only internal direct jumps, and ends before INT3 padding.
FDEs are unwind extents, supported here by CFG/return/padding observations;
this is not a whole-node function-boundary inventory.

The seed catalogue contains no inferred address seeds. Searches of local
packets and `git grep` on the fetched origin/main found the prior structural
packet, native jemalloc linkage and RE-001 dispatch work, and adjacent
RE-018 packets mentioning these FDEs as boundary neighbors. No predicate or
slot-mapping proof for these callbacks was found. Existing name-resolution
and config-getter work is explicitly excluded.

## Observations and exact contract

SysV AMD64 entry uses RCX for the unsigned 64-bit index and RDI for context.
The name resolver at 0x636e67d moves its parsed index from RAX to RCX, then
calls descriptor +8 at 0x636e680. The indexed walk at 0x63a8b5d loads RCX
from the index array, forwards context/array/length in RDI/RSI/RDX, and
calls +8 at 0x63a8b70. Both test the returned RAX for zero. Callback
prologues retain RCX in RBP (arena) or RBX (the other two); incoming RSI/RDX
are not consulted in these three bodies.

Let N be the zero-extended u32 at offset +8 of the object pointed to by
global 0x6712130. Assuming the lock helpers return and referenced state is
valid:

* **arena** returns its named node iff index <= N, or index is 4096/4097.
  At 0x63792b1 it computes index - 4096 modulo 2^64; unsigned <= 1 selects
  both special values. Otherwise 0x63792d4/0x63792d7 zeroes the result only
  when N < index. Equality is accepted. It does not read a per-slot flag.
* **experimental.arenas** and **stats.arenas** have the same decision
  structure, with different return nodes. First, 4096 selects slot 0 and
  4097 selects slot 1, regardless of N. Next, index == N selects slot 0;
  index > N fails. For index < N, slot = (index + 2) modulo 2^32, and
  slot == 0xffffffff fails. Otherwise the state pointer is loaded from
  object +24 + 8*slot. A nonzero byte at that pointer +4 permits the named
  node; zero returns NULL. No null check precedes the +4 read in these
  bodies. This is a state-validity precondition, not a vulnerability claim.

The ordinary-index addition is a 32-bit LEA into ESI at 0x63798b7 /
0x6379997. Consequently index 0xfffffffd below N produces the excluded
slot 0xffffffff; index 0xfffffffe below N wraps to slot 0. Those are
machine-semantics controls, **not evidence that such arena counts are
reachable**. For N equal to a special index, the explicit special-index
branch takes priority (notably 4097 selects slot 1).

All three call pthread_mutex_trylock@plt (0x63f17b0), use a nonzero-result
slow path through 0x63bf680 with RDI=0x6712160, and reconverge before
the decision. The common mutex argument is 0x67121a0. After acquisition
they increment qword 0x6712198; on context mismatch they increment
0x6712188 and update 0x6712190. The slow path stores 1 to byte
0x67121c8; every decision exit stores 0 there before
pthread_mutex_unlock@plt (0x63f0b70). Return-node values are held across
unlock in callee-saved RBX/RBP. The association of these fields with lock
profiling is an inference; the slow helper and its concurrency behavior
are not reconstructed here. The selected object and flag meanings beyond
their offsets remain inferred allocator state.

## Replay and comparison

Run from the assigned checkout, with the authenticated artifact:

```sh
p=research/work-items/RE-002-i3929-elf-ownership-arena-index-abi
python3 "$p/check.py" --rust
(cd "$p" && sha256sum -c MANIFEST.sha256)
make -j2 doctor verify
make -j2 reproduce
```

Python 3.12.3, Capstone 5.0.7, GNU objdump 2.42,
rustc 1.95.0 (59807616e 2026-04-14), Linux x86-64.
The Rust command is `rustc --edition=2021 -C opt-level=2 model.rs -o
work/worker46-followup/arena-index-model` (with packet-qualified source).
It is a standalone standard-library model, with no Cargo graph or external
Rust dependencies. New code is independently authored MIT; no downloaded or
unlicensed source was copied.

The Python check decodes authenticated instructions and statically evaluates
only the pure decision slices with synthetic state: no captured native
instructions, helper calls, host pointers, mutexes or target writes execute.
Unknown opcodes/reads fail closed. Each path is bounded to 40 steps. Full
body records are compared unchanged against observations.json. There are
no normalization masks or native byte-identity claims.

The independently authored Rust model's three outputs (arena acceptance,
selected slot or -1, flag-gated acceptance) match all **480** static cases.
Both stateful callbacks are checked separately against the same inputs.
Cases span 11 counts (0 through u32::MAX boundary classes), 64-bit index
extremes, N-1/N/N+1, special-index neighbors, wrapping slots and flag values
0/1/255. Every conditional jump in each decision slice has both outgoing
edges covered; instruction coverage is 9/23/23. This finite corpus does not
prove all 2^64 index/count combinations.

Six semantic corruption controls must produce mismatches: changing count
equality (27 cases), losing the second special index (18), removing the
count alias (27), reversing the flag condition (219), changing the ordinary
slot displacement (132), and removing the UINT32_MAX exclusion (6).
They alter only in-memory decoder input after artifact authentication.

`cases.tsv` is the compact original static-evaluation output: columns are
index, count, flag, arena-accepts, selected-slot-or-minus-one, stats-accepts.
`offline.log` retains the replay result. `--write` regenerates evidence;
it is not the verification invocation.

## Verification and remaining gaps

Focused replay and Rust comparison pass. `make -j2 doctor verify` and
`make -j2 reproduce` pass, with verbose logs under ignored
work/worker46-followup/. An initial control run rejected an unsupported
CMOVBE mutation; evaluator support for that control and NOP/CMOVNE was
added, and all controls reran successfully. The first frozen-record replay
exposed a tuple/list JSON comparison mismatch; storing relocation records
as lists fixed it without changing captured values or expected cases. One local heredoc attempt failed
before dispatch with `no space left on device`; using the authorized
single-command form of ./run allowed remote work to continue.

No integrated callback implementation, Rust machine-code comparison,
two-build reproducibility, full helper closure, runtime-state reachability
or whole-executable identity is claimed. Full suite/catalogue remain
coordinator-owned. Prior packets, shared registries and gates are unchanged.
Next: establish the writer/initialization invariants of object +8 and the
slot-array +24 entries that these three callbacks consume.
