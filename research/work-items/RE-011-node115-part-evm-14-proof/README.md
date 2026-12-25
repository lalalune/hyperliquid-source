# RE-011 #3918 · Scaled EVM call input and gas on Linux x86-64 #115

Base revision `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Static target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The current catalogue credits the selector 241/241 raw bytes with zero
differences. No registered byte window intersects its caller
`0x2a6ab20..0x2a6b79d`. All 3,197 caller bytes remain outside identity
credit. RE-021-scaled-precompile-route-115 identified the path. This change
reconstructs the scaled branch in Rust and checks the borrow lifetime at
the callback across three normal return paths.

## Replay from repository root

```sh
p=research/work-items/RE-011-node115-part-evm-14-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/part14-replay.log && diff -u "$p/offline.log" work/part14-replay.log
```

The verifier prints the exact Cargo and rustc commands with TMP standing
for a fresh work directory. It uses Python, Capstone 5.0.7, pyelftools,
the repository FDE parser and rustc 1.95.0. Only independent Rust runs.
`make doctor` passed. The first `make verify` timed out. On retry import
checks passed and packet verification failed on the unrelated
`src/exchange/src/perp_trade_limits.rs` digest before these changes.
See baseline.log. No shared files changed.

## Observations

* The frame calls the router at 0x2984373. Provider byte +0x88 and
  selector miss both branch to 0x2a6ab9d on zero. The selector call
  through slot 0x64e7138 resolves to 0x46a0eb0. R8 receives RAX and
  R12 receives RDX. R13 from +0x50 distinguishes direct input.
* For zero R13, 0x2a6acde loads a context pointer via +0x3b8.
  The unsigned counter at +0x10 must be below 2^63-1. Failure calls
  through 0x64e1090 to 0x1680ba0, the 47-byte borrow panic identified
  in RE-002-node115-held-helper-link. The increment precedes the
  subtraction of start from end. Carry or end above length restores
  the old word at 0x2a6b046, sets BPL and supplies (1,0). Equality
  with length passes. The accepted path clears EBP.
* 0x2a6b053 divides gas by R12 using unsigned 32/64-bit paths.
  0x2a6b07d calls R8. A zero result word skips multiplication.
  Otherwise 0x2a6b0a7 multiplies the cost at rsp+0x60 by R12.
  Overflow selects all ones. The ordinary product, zero word and
  overflow paths all decrement [R15] iff R13 and BPL are both zero.
  The verifier checks both successors of each release decision.
* The complete 84-byte compiled shared_input helper in offline.log
  has the same unsigned guard, underflow and end predicates, with
  pointer and length +16 and +24 from the counter in both images.
  The standalone helper reports absence for rejected slices. Its
  PC32 location reference and GOTPCREL borrow panic call remain
  unplaced. No byte masks or target operands enter the Rust build.
  Changing JA to JAE in an in-memory copy of the end check at
  0x2a6ad21 preserves its destination and fails predicate validation.

## Interpretation and tests

`src/node115-evm-scaled-precompile-selector/scaled_call.rs` uses the
existing dependency-free selector and std. RefCell models the observed
counter. A valid empty range holds the guard through invocation. An
invalid range releases it first. The address keys an injected callback
because lib.rs contains placeholder function bodies. Result success
models a nonzero first word. The generic adapter is compiled by the
new tests/scaled_call.rs integration test and separately as a library
against the real selector rlib. It is not exported from the hash-pinned
lib.rs or integrated into a complete provider.

Four new tests cover six ranges on two callback exits, borrow conflict
before range rejection, disabled/miss and direct routing, and 105
gas/cost cases across seven keys using a widened product oracle. Three
existing selector tests also run. The replay compares decoded structure
and Rust behavior against the stated static interpretation. It makes no
claim about callback ABI or bodies, panic unwinding, ordinary dispatch,
frame effects, whole-caller equality or runtime equivalence. No new
registerable identity row or gate change.
