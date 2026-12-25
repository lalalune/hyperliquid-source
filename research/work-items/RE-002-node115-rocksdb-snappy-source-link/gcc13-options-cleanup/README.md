# RE-002 #11391 · GCC exception settings in db_options callback copies

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at repository base 738a6fd6252f8fe47ba8794c8853d1bf8ba35aa5.

## Reproduce

From the repository root with Python 3.12, make fde-index outputs and Ubuntu
GCC 13.3 / binutils 2.42 as in results.txt, run

    d=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-options-cleanup
    python3 "$d/replay.py" > work/options91.log
    cmp work/options91.log "$d/results.txt"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Two runs reproduced the log. Offline object builds only. The independent
MIT probe uses forward declarations from the two db_options.o symbol
signatures in the parent source comparison and installed libstdc++ headers
under existing terms. GCC options are -std=c++17 -O3 -fPIC -ffunction-sections
plus the single change printed per build. No Rust build or runtime test.

## Evidence and comparison

The range-unwind comparison could not distinguish -fno-exceptions.
Here it removes the landing pad and resume relocation, drops both LSDAs
and yields 81 instead of 118 bytes per constructor. With -fcf-protection=none
each is 106 bytes. Default, -fno-rtti and -fno-asynchronous-unwind-tables
give identical objects. This is a local discriminator consistent with the
GCC stamp in docs/TOOLCHAINS.md. It does not establish package-wide flags,
the original build command, Rust unwind policy or a unique compiler.

| C2 entry VA | exclusive end | C1 alias call | FDE | LSDA |
|---|---|---|---|---|
| 0x60a63d0 | 0x60a6446 | 0x60b0241 | 0x1405324 | 0x421b28 |
| 0x60a6450 | 0x60a64c6 | 0x60b02e5 | 0x140535c | 0x421b34 |

The static initializer at 0x60aa2b0 calls distinct copies despite identical
unlinked code. Both clear the destination, return early for a null manager,
or invoke the source manager at +0x35 with operation 2. The unsigned
call-site table covers [0x35,0x37) with cleanup at +0x51, action zero.
This path conditionally invokes the destination manager with operation 3
at +0x6c, then calls _Unwind_Resume at +0x71 with no further landing pad.
Indirect identities depend on runtime state.

Replay checks both parent hashes and GCC relocations. At known placements
it resolves the PLT32 call, CIE distance and PC-relative text, LSDA and
indirect personality references. The shared zPLR CIE at 0x13d7108 points
through 0x64fee68 to __gxx_personality_v0. The resume PLT stub at 0x63f0a50
jumps via 0x64ee178. Dynamic relocations confirm both imports. Text/PLT
offsets are VA minus 4096, exception records use VA directly. Each check
prints built and target hex followed by independent one-bit mutation offsets.
No masks or target code used as input.

## Results and limits

Candidate metadata for controller deduplication is two complete 56-byte
FDEs and two 12-byte LSDAs. Shared 32-byte CIE, 236 previously matched
text bytes and two caller edges are context. No gate requested. Next
test RTTI removal on the version_builder thread state vtable.
