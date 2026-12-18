# RE-009 #3910 · Upper storage root buffered writer

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe source at 0ae6057108. ELF virtual addresses. Static only.

## Observations

The [upper root cleanup](../RE-009-i3910-upper-root-drops/) left the
writer behind two direct calls unmatched. The SnapshotRoot drop at
0x4e51090 calls it at 0x4e510ad. The optional child at 0x5b269c0 calls
it at 0x5b269fc. Their compiler PLT32 references at +30 and +61 name
one BufWriter drop. FDE 0x137f46c covers [0x582c300,0x582c404).
The emitted STT_FUNC and its FDE both cover 260 bytes.

The panicked flag at +24 bypasses flushing. The zero length check at
0x582c324 also skips the loop. At 0x582c359 the nonempty path calls
through rbp with the sink at +32, data pointer plus consumed bytes and
remaining length. At 0x582c364 it reloads the length. The branch at
0x582c370 retains the equality case and avoids a second load on this
path. The bounds failure paths use two distinct Rust Locations.
Unwinding through 0x582c3eb invokes the buffer guard.

## Comparison

[build.sh](build.sh) uses the unchanged locked [root probe](../RE-009-i3910-a-root-release/)
and its real SnapshotRoot and BLAKE3 sink. The ordinary level-3 build
emits a 350-byte writer, with a separate WriteZero path. In exploration
marking Sink::write inline produced 255 bytes with a second length load.
Leaving the source unchanged and raising the final crate's LLVM inline
threshold to 300 yielded the shorter control flow and a full match.
This establishes a sufficient build configuration only.

Two build trees agree. [census.json](census.json) records linked compiler
bytes, symbols, raw differences and nine four-byte RELA fields. Before
placement 233/260 bytes agree, including 224/224 outside those fields.
The checker takes each destination by symbol or Location role from the
[lower writer](../RE-009-i3910-a-root-release/verify_root.py). It checks
both file, line and column triples, the BLAKE3 update, two slice failures,
memmove, BufGuard, unwind PLT and cleanup panic bindings. No displacement
in the writer under comparison selects a destination. Computing S + A − P
with addend −4 gives [bodies.bin](bodies.bin), 260/260 with zero masks.
Shifts by ±1, each incorrect slot and one bit flipped at every position
fail equality. The CFI after augmentation agrees excluding trailing zero
padding. LSDA bytes through the type table base at 0x3d1450 agree (36/36).
The target CIE and personality slot are checked separately.

## Reproduce

From repository root on x86-64 Linux with Python 3.12, rustc 1.95.0,
the locked Cargo inputs and native linker. The two output directories
are work/upper-a and work/upper-b. The final rustc invocation retains
linker relocations, ThinLTO, 16 codegen units and overflow checks.
No probe or captured executable is run.

~~~sh
d=research/work-items/RE-009-i3910-upper-writer
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh"
for i in a b; do python3 -B "$d/census.py" "$i"; done >work/upper-writer.log
cmp work/upper-writer.log "$d/offline.log"
~~~

Only one rust-std dependency extent is proposed. No repeat credit
for either caller or the lower writer. No component gate change.
The global linker layout, helper bodies, other task tables and complete
ownership denominator remain open. Next compare output delivery through
the point task slot at 0x6449528.
