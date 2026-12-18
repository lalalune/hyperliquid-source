# RE-001 #3929 · REVM interpreter and provider initialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e581b217f3. Foundation allocation. Which dependency functions initialize
the interpreter and the default provider? All three S3 ledger rows have
empty attribution. Addresses are ELF virtual addresses, ends exclusive.

| Unwind index | Extent | Compiler attribution | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| 120919 | 0x5be8ff0..0x5be9227 | vendored-crates, Interpreter::default | 521/567 | 507/507 |
| 120940 | 0x5bee2a0..0x5bee2d3 | rust-std, Once::call_once_force closure | 42/51 | 39/39 |
| 120946 | 0x5bee500..0x5bee533 | rust-core, FnOnce vtable shim | 42/51 | 39/39 |

## Observations and inference

Calls at 0x2317323, 0x3d98003 and 0x5b2bda3 pass r12 in rdi through
0x64e4fc0. Its RELATIVE addend is 0x5be8ff0. That body requests allocations
of 0x8000, 0x1000 and 0x30 bytes. The compiled public interpreter default
uses Stack::new, SharedMemory::new and default bytecode. Both references
to the default bytecode static use 0x64e6c78, resolving to 0x64fdfc0.
The cold path calls 0x5be8ae3. Cleanup calls through 0x64e4fb0 to the
56-byte Rc::drop_slow at 0x5be8f70. The 48-byte LSDA at 0x3fd4a0 is
identical. The 40-byte Bytes table at 0x64bfdb8 has the same five slots
in compiler order. The uniqueness and drop bodies match raw.

The two 51-byte unlinked sections have identical bytes and distinct
symbols. The 69-byte OnceLock::initialize at 0x5bee2d3 selects 0x64c0088
at 0x5bee2fc. The compiler's R_X86_64_64 references identify the shim
at +24 and closure at +32. Both clear the captured pointer. If it was
non-null they write 1 and the table address 0x64bff60 to the destination.
Otherwise both select 0x64c00b0 (std/src/sync/once.rs 219:49) and call
the unwrap failure slot. The adapter uses column 20 instead. These are
the public revm-precompile interface::crypto OnceLock paths. The probe
compiles the actual DefaultCrypto implementation. The 168-byte table's
header and 18 method offsets match the target structure. records.json
pairs each compiler reference with the target RELATIVE addend at that
offset. These method identities remain inferred. See also the adjacent
registry pair in RE-002-node115-dep-forks-revm-precompile-proof.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, binutils 2.42, rustc 1.95.0 (59807616e, LLVM 22.1.2) and cached
locked dependencies. Use cargo +1.95.0 fetch --locked --manifest-path
for the two manifests pinned in MANIFEST.sha256 if needed. build.sh
uses separate public library probes from Wave 2b and Wave 3 with
ThinLTO, overflow checks, two probe units and eight interpreter units.
The linker is disabled with -Clinker=true. No captured code runs.

```sh
set -eu
p=research/work-items/RE-001-node115-revm-default-initializers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/initializers-a work/initializers-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
mkdir -p work/control-src
cp "$p/interpreter.rs" work/control-src/
sed '/^probe provider/d;s/ -p tikv-jemallocator --config .*/ -p tikv-jemallocator/' "$p/build.sh" >work/control-src/build.sh
bash work/control-src/build.sh work/control-units
nm -S work/control-units/obj/interpreter.revm_interpreter-*.rcgu.o | grep '7default' | diff -u "$p/default-units.log" -
```

## Results and limits

Two builds reproduce objects.bin and records.json. Initial capture used
--record followed by --register in a second root, then make catalogue.
The unlinked sections have 605/669 bytes equal. All 585 bytes outside
21 four-byte PC32, GOTPCREL or PLT32 fields agree. No placement is
applied. The replay checks every displacement, target GOT addend and
the unwind PLT import. It rejects individual displacement changes,
truncation, opcode and LSDA mutations, and four changed indirect slots.
Without the interpreter unit override, the symbol shrinks to 560 bytes.

No extra credit for either 69-byte adapter, Rc cleanup, or Bytes helpers.
Other allocator and panic bodies, Bytes conversions, provider methods,
the full unwind programs, link placement, fork versions, build graph and
runtime behavior remain open. These are independent probes of two
dependency versions. No identity gate requested. Next resolve the
CreateInputs::created_address call group at 0x5be8480.
