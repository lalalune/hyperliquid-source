# RE-001 / #3907 under #3929: missing deque96 sizing ABI

Worker 38; independent MIT Rust and static evidence only.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fadf2d3badc918016d2f1c26ffce01662`.
Latest fetched main checked: `1183c359e4604db71899ca92b082cea5c0fc5e89`.
Prior branch remains untouched. Only this new packet is changed.

## Gap and result

The whole-serialization-proof packet lists `0x24e8860` as missing; the current
serialization window registry contains its caller and four-integer helper but
no comparison for this function. The seed catalogue has no inferred seeds.
The latest-main scan checked all 39 changed packet READMEs for this address and
found no overlap; target, serialization registry and seed catalogue were
unchanged. Main's two changed `abci` files are not inputs to this packet.

This resolves a bounded ABI question for the **complete 536-byte FDE
`0x24e8860..0x24e8a78`**: its container access and split traversal are compatible
with rustc 1.95.0 `VecDeque` of 96-byte records, and incompatible with a `Vec`
header. It also establishes the per-record size-operation order. This is **not
a full-body Rust byte match**; identity stays false and no coverage credit or
full-scope gate is requested.

## Static observations

All addresses below are original ELF virtual addresses. `target.asm` contains
complete decoded bodies for the missing function, its two helpers and caller;
`measurements.json` records actual `.eh_frame` bounds, body digests, instruction
counts, every direct branch and call, and the overflow GOT binding. No original
code is executed, emulated, copied into a compiler output, or normalized.

- Input `RSI` points to a four-word header. `+24` is the count, `+0` the span
  capacity, `+16` the logical head, and `+8` the storage pointer. The nonempty
  path computes head minus capacity when head >= capacity, the tail span and
  remaining prefix span; the empty path uses zero span indices. Pointer
  scaling is `index * 3 << 5`, i.e. **96 bytes**. Both spans are traversed in
  logical order, with the second span starting at the storage pointer.
- Count is sized first by `0x29360e0`, with writer state at encoder `+16`,
  zero EDX and count in RCX. An empty container still contributes one byte.
- Each record first increments the size by **20**, with checked overflow.
  The two 32-byte groups at record `+24` and `+56` are copied into temporaries
  and passed, **in that order**, to `0x2788050`. That helper visits four u64
  words at `+0,+8,+16,+24`, each through `0x29360e0`. They are not raw byte
  arrays: eight zero integers contribute eight bytes, not 64.
- After both helpers succeed, size increments by **1**, then the element
  pointer advances by 96. The function computes record `+88` but this sizing
  body does not load its value. A bool or octet there is compatible, not proven.
- Primitive size thresholds are 251, 65536 and 2^32, with sizes 1,3,5,9.
  Multi-byte integer sizing commits its one-byte marker before adding the
  payload. Overflow can therefore leave the marker counted. Fixed-width
  addition does not commit on overflow. Panic calls bind through
  `0x64df520 -> 0x1681da0`; the panic backend is not reconstructed here.
- Only success tag **8** continues past each helper. Failure copies the
  32-byte helper result to the caller's output; success writes its tag only.
  The exact Rust error enum and padding validity remain unresolved.
- A whole-text E8 candidate scan, admitted only at decoded boundaries within
  actual FDEs, finds one direct caller: `0x27027d1` in
  `0x2702730..0x27027fd`. That caller passes its second container at `input+32`
  on the non-niche arm. This is the previously matched `TwoNiches32` encoder.
  Indirect incoming references are not exhaustively ruled out.

## Rust witness and counterexamples

`model.rs` is independently authored. Its explicit `repr(C)` record is a
**compatible witness**, not a recovered original declaration: 20 octets,
implicit alignment padding, two `[u64;4]` groups and bool give size 96,
alignment 8, and offsets 24,56,88. Application field names, signedness/domain
identity and the last byte's meaning are not recovered.

Two fresh object builds give identical ABI probes. `deque_len` reads `+24`,
whereas the compiled `vector_len` counterexample reads `+16`. The actual
`VecDeque::as_slices` probe (`probe.asm`, 95 bytes) reads offsets 0,8,16,24 and
reproduces the target's capacity/head split arithmetic and 96-byte scaling.
The register allocation differs; no probe is presented as the whole function.

The executable checks run only newly authored Rust, in debug and optimized
builds. Six tests per build cover:

- 3,416 capacity/count/rotation cases, comparing visit order both against
  `as_slices` and independently calculated logical sequence IDs;
- count-prefix boundaries 250/251/252/65535/65536;
- eight integer boundaries, exact overflow limits and partial state;
- all 32 remaining-capacity cases 0..31 for one zero-valued record;
- field/header size and offsets, and the raw-32-byte-array counterexample.

Six separately compiled mutations fail these checks: raw-width integer groups,
reversed group order, reversed deque iteration, omitted final byte, atomic
whole-varint update, and wrong fixed width. Fourteen target instruction-byte
mutations fail anchor checks below the whole-file digest guard. These controls
check the evidence and authored projection; they are **not differential target
execution**. The model maps observed overflow panics to `Err(Overflow)` solely
so tests can inspect intermediate state. It does not claim native error ABI.

## Replay and verification

From repository root, offline Linux x86-64 with rustc 1.95.0, Python,
Capstone and pyelftools (exact versions and rustc flags in measurements):

```sh
python3 -B research/work-items/RE-001-i3907-r6w38-deque96-size-abi/replay.py
(cd research/work-items/RE-001-i3907-r6w38-deque96-size-abi && sha256sum -c MANIFEST.sha256)
```

Replay verifies the target digest, FDE/CFG/xrefs, stored observations, ABI
probe bytes and controls; compiles serially (one build job); and writes
transient artifacts only to `work/w38/replay`. `--write` regenerates only this
packet's three static/compiler exports. `offline.log` retains passing output.
No Cargo dependencies, captured binaries, network, services or external inputs
are needed by replay. The initial probe compilation rejected `no_mangle` under
`forbid(unsafe_code)`; removing that lint corrected the declaration-only probe.
There are no unsafe operations in the Rust model. This initial failed build
is not credited as validation.

`make doctor`, `make verify`, `make reproduce`, final default replay and
manifest verification pass. Doctor reports Ghidra and Rust 1.94.1 unavailable;
this packet uses neither. Full suite and catalogue validation remain assigned
to the coordinator. No production, registry or generated changes are made.

## Limits and next question

**New whole-function comparisons: 0.** No full-body candidate match, linked
relocations, unwind/LSDA parity, native failure ABI, allocation backend,
application type identity or whole-node equivalence is claimed. The static
helper closure here stops at the primitive's overflow panic. A sizing encoder
also cannot establish the actual bytes written by its write-pass counterpart.
Next: author the full generic deque encoder with the established native error
and SizeWriter ABI, compare all 536 bytes and its unwind metadata, then locate
and verify the corresponding write-pass function.
