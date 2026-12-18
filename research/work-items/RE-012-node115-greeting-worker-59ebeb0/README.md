# RE-012 #3927 | Which worker builds a snapshot inline?

Node-runtime research allocation, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 42f46792e2 with the lane's [reader](../RE-012-node115-greeting-readers-4fc0160/)
and [pool](../RE-012-node115-greeting-pool-59ea8a0/) probes. Static only.
All addresses are linked ELF VAs with exclusive ends. This comparison covers
one rayon-core 1.12.1 instantiation including an inlined closure. Allocate it
once to vendored-crates. No separate credit for the closure or gate change.

## Evidence

The two calls at 0x4fc2450 and 0x4fc2577 reach 0x59ebeb0..0x59ec1f7.
The unique overlapping FDE is at 0x139ffc8 with LSDA at 0x3e2a0c.
The worker loads fs:[-0x488] at 0x59ebee0. Null goes through the LocalKey
path at 0x4f0d500. Otherwise it adds 128 to the pointer at worker+0x110
and compares the result to rsi. Inequality calls 0x59ea8a0. The two
scheduled cases are covered by the pool probe.

On equality, 0x59ebf01 forms the address of engine+0x450 before reading
the clock. The 0x4e48ee0 call receives that address, a stack address
with a zero first word and flag 1. Afterward the worker follows the engine
pointer at +0x450, reads a word at +0x28 and copies three 0x810-byte
regions from +0x1200, +0x1b08 and +0x2410. It allocates 0x1830 bytes,
copies the packed regions, and builds a second 0xb0-byte allocation
with two leading ones. The tag at +0x28 is 0x8000000000000003, the
first allocation pointer follows it and the word from +0x28 goes at +0xa8.
The 0x64f01d8 state test and Once call agree with the existing
[argument cache](../RE-001-node115-foundation-build-mode/). The elapsed
time calculation precedes the five-word result write. These observations
support the Arc, boxed array and optional pair layout in the probe. The
concrete types, clock purpose and encoder semantics remain inferences.

## Implementation and comparison

[build.sh](build.sh) reuses the independent Rust model, dependency locks,
PIC, four codegen units, checked overflow and ThinLTO in the pool probe.
Its original worker measured 836 bytes. In that object the failure cleanup
calls the destructor of the Arc allocation at rsp+0x68. In #115 the failed
second allocation prepares rsp+0x78 and calls the payload destructor at
0x5a50710 from 0x59ec1af. The selected model retains a second job that
consumes a payload and sets the probe crate's LLVM inline threshold to
200. These are reproduction choices. There is no claim of such a second
job or this compiler flag in #115. With only the extra job the inline cost
is 240 against threshold 250. With only the lower threshold the cost is
-14760. Both controls inline the payload drop and give the same rejected
836-byte body. Together the changes leave the payload call outlined.

[census.py](census.py) compares two fresh object exports. [bodies.bin](bodies.bin)
is the complete 839-byte STT_FUNC. [census.json](census.json) retains
both controls, raw offsets, relocations, data and unwind bytes. Of one
body, zero are raw-equal and one is relocation-qualified. 750/839 raw
bytes and 724/724 bytes outside fields agree. The 115 excluded bytes are
28 four-byte operands plus the three-byte register-preserving GOTTPOFF
IE-to-LE rewrite. The checker verifies the rewrite, TLS immediate and all
27 other destinations. Two PC32 addends are +20 for the state at +24.
All others are -4. CFI agrees outside CIE, PC and LSDA pointers, with
personality slot 0x64efa28. All 64 LSDA bytes agree. [offline.log](offline.log)
records 839 rejected one-bit changes and two length changes.

The checker follows memcpy's import, six distinct relative GOT slots,
the latch accessor, the mode cell and two Once vtable entries. It compares
the complete Once file, line and column. These are edge and layout checks.
The encoder and initializer remain opaque in the model. In this build
the payload drop is 43 vs 166 bytes and Arc slow release 123 vs 100.
Separate matches in the [Arc packet](../RE-012-node115-replica-arc-5a8b8e0/)
do not resolve this linked-build gap. Dynamic scheduling, TLS placement,
whole-program data and unwind equivalence remain open. Next compare the
standalone builder at 0x5444fa0, whose cleanup uses the enclosing header.

## Reproduce

From repository root on Linux x86-64 with the locked dependencies cached.
Use fresh output paths. Add --write to the first census invocation to
regenerate the exports. No captured code or probe executable runs.

```sh
b=research/work-items/RE-012-node115-greeting-worker-59ebeb0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
for i in a b default single; do
    mode=$i
    case "$i" in a|b) mode=selected;; esac
    bash "$b/build.sh" "work/final15$i" "$mode" >"work/build15$i.log" 2>&1
    grep '4LiveEBI_.*ArcInner' "work/build15$i.log" | head -1
done
nm -SC work/final15a/driver.probe.*.o | grep -E ' [tT] .*drop_in_place::<probe::Live>| [tT] .*Arc<probe::Live>.*drop_slow'
python3 -B "$b/census.py" --builds work/final15a work/final15b work/final15default work/final15single
python3 -B "$b/census.py"
python3 -B -m unittest tests.test_abci_snapshot_handoff115 tests.test_abci_greeting_115
(cd "$b" && sha256sum -c MANIFEST.sha256)
```
