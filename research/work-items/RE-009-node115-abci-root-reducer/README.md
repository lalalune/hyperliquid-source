# RE-009 #3923 | Sparse ABCI tree reduction at 0x141a250

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence against the ELF. The independent Rust model builds on the
root-child-finalize and i3910-b-root-result observations. Repository
reference `a2810ac4bb` (base of the preceding lane replay). No gate requested.

## Observations

The indexed FDE at VA 0x103d818 covers [0x141a250,0x141a8bf). Two
callers at 0x4e34320 and 0x4e34ce0 use GOT 0x64df500 at 0x4e34999
and 0x4e35359 respectively. The same slot resolves back to this entry
at 0x141a3f1 and 0x141a595. There is no virtual dispatch in this extent.

* RDI receives the output pointer and RSI points to the consumed input.
  First word 0x8000000000000000 selects a pointer at +8. At 0x141a281
  the function reads its byte +24, then copies 0x778 bytes from +32
  into the stack at +0xf0. Flag 1 selects a diagnostic using 11 bytes
  at 0x450102. The length at +16 gates the call at 0x141a2d2. The
  call at 0x141a2e8 always runs on this normal path. Tag zero and
  32 result bytes at +1 precede sized release of the 0x798-byte box.
* Otherwise 24-byte elements are consumed in order. Word
  0x8000000000000001 skips recursion while advancing the index. The
  first retained element and the later ones use distinct recursive
  sites. The growth path at 0x141a6a5 passes size 0x30. Output tag 1
  carries a vector of indexed values. The checked index increment
  references 0x63f3c38, a file-backed location record inside the
  address range also described by TLS NOBITS. Its relative pointer
  resolves to 0x4354fc. The compiled filename, length, line and column
  match the target's enumerate.rs, 91, 120 and 17.
* The leaf unwind path at 0x141a83b tests a 32-bit word at stack
  +0x180 and clears it at 0x141a845 if nonzero. This is +0x90
  in the moved sink. The diagnostic, location and both unwind
  records are checked in `check.py`.

## Reconstruction and controls

`producer.rs` models a boxed BufWriter over BLAKE3. Taking the writer
apart recovers the buffer even on the writer-panicked error path,
prints `hash error\n` in that case, updates only for nonempty buffered
data, and finalizes. Children use enumerate before filter_map, keeping
original indices across missing rows. Layouts and names are inferences.
The unit tests exercise empty, all missing, sparse nested and growing
inputs, sizes and offsets, and writes of 0, 1, 32767, 32768 and 32769
bytes. They run at optimization levels 0 and 3 on the model alone.
The error and overflow paths have static coverage only.

Both release builds produce the same 1647-byte STT_FUNC, fields, data,
helper comparisons and frame. Raw equality is 1550/1647. Exactly 29
four-byte PC32, PLT32 or GOTPCREL fields from the object are excluded,
giving 1531/1531. Only this FDE matches among 12 equal-size peers.
Each unmasked byte mutation fails. Flipping the low bit of each field
passes the mask alone but redirects its decoded destination. Checking
the ordered symbols, imports, dynamic slots and displacements and
applying S + A - P gives 1647/1647. `bodies.bin` stores the original
unplaced object code. `census.json` retains differences, hashes,
reference sites, operands and both frames. Replay allows renumbering
of compiler-generated anonymous symbol hashes only via stable_symbols.
The LSDA including all 17 call sites and executable CFI agree. The
object has four extra zero padding bytes and rust_eh_personality
remains unlinked against 0x5cad7b0. A short range fails the frame check.

The three existing lockfiles all specify BLAKE3 1.7.0. The sv1 build
(ArrayVec 0.7.8) matches. The build1 control (0.7.4) uses +0x860
instead of +0x180 at both unwind accesses, missing offsets 1518, 1519,
1528 and 1529. The harness control (0.7.9) omits that conditional
clear and produces 1620 bytes. The locks differ elsewhere too.
This discriminates these builds without proving a unique dependency
version or original crate graph.

## Replay from repository root

Use Linux x86-64, Rust 1.95.0, Python 3.12 with Capstone 5.0.7 and
pyelftools 0.33. The first loop is only needed to populate a cold cache.

```sh
for h in RE-010-node115-l1-shared-hash-byte-matches/harness RE-002-node115-thinlto-std-vendor-census/sv1 RE-002-node115-vendor-census/build1; do
  cargo +1.95.0 fetch --locked --manifest-path research/work-items/$h/Cargo.toml --target x86_64-unknown-linux-gnu
done
p=research/work-items/RE-009-node115-abci-root-reducer
bash "$p/run.sh" > work/reducer.log
diff -u "$p/offline.log" work/reducer.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --no-show-raw-insn --start-address=0x141a250 --stop-address=0x141a8bf artifacts/node/115/hl-node
```

`run.sh` builds locked release dependencies offline under REDUCE_BUILD
(default work/abci-reducer). The Rust 2024 producer uses two codegen
units and embedded bitcode. The 16-unit ThinLTO consumer supplies the
jemalloc allocator. The linker is disabled with -Clinker=true and
-Csave-temps retains the objects for inspection. No captured code runs.
The original recording used `REDUCE_BUILD=work/it92 bash "$p/run.sh" --write > "$p/offline.log"`.
On the pre-registration tree only, use `bash "$p/register.sh"` followed
by `make catalogue`. Only this FDE goes to fp-abci.

## Remaining scope

The direct reserve (0x141b050), row vector drop (0x141aa00),
ControlFlow drop (0x141bf00) and input iterator drop (0x141c180)
also match after independent placement of their 21 fields. Their 832 bytes are excluded from this claim. Their unwind records are unverified here.
Allocator, panic, I/O, BLAKE3 and other transitive bodies, callers,
global placement, production ABI and whole ELF identity stay open
here. Next compare the downstream growth and node cleanup calls
at 0x141af60 and 0x141c010 against their owning evidence.
