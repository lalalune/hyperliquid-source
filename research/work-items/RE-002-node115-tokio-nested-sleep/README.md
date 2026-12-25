# RE-002 #11389 · Both sleep branches and their unwind paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and object inspection. No node or probe execution.

The complete 253-byte FDE `0x2a95c40..0x2a95d3d` matches after placement
of all ten compiler fields. The rustc-generated outer future drop agrees
on 216 raw bytes, including all 213 literal bytes. The
[original probe](../RE-001-i3929-reversed-choice-blocks/) agreed on
210 raw bytes and 207 literals. Keep that evidence and its six misses
at +45, +92, +140, +168, +210 and +233 as the negative control.

## Observed and inferred structure

The outer discriminant at +41 selects a single suspended child at +168
for state 3, or two checks at +192 and +184 for state 4. The two
scheduler handles lie at +64 and +80, immediately followed by timers
at +72 and +88. The previous manually gated model emitted two pairs of
blocks in the opposite order. The new probe uses safe asynchronous Rust
and Tokio 1.53.1 Sleep. One branch awaits the timer wrapper directly.
The other awaits an extra layer which owns two words. Rust 1.95.0 now
emits the target block order without manual drop logic or LLVM changes.

The five outer words and a flag model the observed storage and the two
await states. The source names, application payload, predicate, delay
values and behavior of the polling routine are unresolved. Only drop
glue is compared. A single 41-byte array changes the extent to 252
bytes. Exchanging the two await sites gives 257 bytes. Both controls
are compiled with the candidate in the same object.

## Link and unwind checks

The replay hides the entire subject while predicting its ten fields.

* Seven incoming calls agree on this entry. The frames at `0x2accee0`
  and `0x2ad0db0` each invoke a separate 124-byte wrapper twice.
  Its +12 call leads to a 1,206-byte caller of the subject. Both larger
  frames also call the same third 124-byte wrapper twice.
* All three wrappers reach Timer at `0x2abc7e0` and Sleep at
  `0x2a9e950`. Both match compiler sections. Of ten matching single
  waits and ten matching chained waits, one of each has both edges to
  this same Timer. The runtime, unwind and panic fields in these
  disjoint sections agree. The replay rejects all 34 alternate Timer
  placements, each shifted or omitted field and every raw literal or
  placed byte flip. Only six GOTPCREL and four PLT32 fields are applied.
* The repository unwind reader checks range, CFA program, CIE, personality,
  language-specific data area (LSDA) and types. The compiler and target
  agree, including seven LSDA entries. The ranges +63..+72 and +174..+183
  route failed state-4 releases to +201. The +110..+155 range routes
  state-3 releases to +224. The landing paths use +88 and +72 respectively.
  The helper calls at +211 and +234 have panic landing pads at +218
  and +247. Mutation checks cover every LSDA, CFA and CIE byte.

## Replay

Use the default locked build from the
[P01 dependency preparation](../RE-002-node115-hashbrown-hyper-resolver-tcp/README.md).
The argument names the directory containing `harness/Cargo.lock`
and `target/release/deps`. Only the Tokio rlib is passed as a direct
dependency. Unmodified Rust 1.95.0 compiles one library object at
opt-level 3 with overflow checks and one codegen unit. No LTO, custom
LLVM pass or linker is used. Two fresh compiler outputs and the
independent unwind reader log are recorded in `offline.log`.

```sh
d=research/work-items/RE-002-node115-tokio-nested-sleep
PYTHONPATH=tools python3 -B "$d/rebuild.py" "$dir/default"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

This replaces one rust-core window. The other matching sections are
witnesses only. No additional timer, caller or whole-ELF credit is claimed.
