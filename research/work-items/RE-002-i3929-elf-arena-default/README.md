# RE-002 #3929 · Default arena configuration and extent hooks

RR04 ELF integration, Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `565461e0c1b1a53833d0f3b82f4c6b04cadcf0ca`.
Static native dependency evidence. No registry credit or gate change.

## Question

What is the 16-byte template passed at 0x6364850, and what is the
RELRO self-pointer at 0x64da4b0? The [caller study](../RE-018-node115-second-handler-caller-1site-6364790-leaf/README.md)
identified the argument. The [extent study](../RE-002-node115-native-jemalloc-extents-linkage/README.md)
identified implementation calls. Here the object files supply both
data definitions, all ten relocation bindings and a caller with a direct
reference. The separate [control tree](../RE-002-i3929-elf-ownership-jemalloc-ctl/README.md)
begins immediately after the configuration at 0x64da4c0.

## Observations

[Raw output](offline.log) uses original VAs. Subtract 0x2000 for
.data.rel.ro file offsets and 0x1000 for .text. The seed catalogue
has no inferred address for this comparison. Boundaries use complete
.eh_frame FDEs and compiler symbols covering whole sections.

The 16-byte arena.pic.o object named arena_config_default has one
R_X86_64_64 edge at +0 to ehooks_default_extent_hooks and a trailing
word 1. The native 16 file bytes are identical, with R_X86_64_RELATIVE
at +0 resolving to 0x64df1a0. The definition in the locked jemalloc
src/arena.c at line 52 initializes metadata_use_hooks to true.
The 72-byte ehooks.pic.o object and native array likewise agree,
including the nine zero pointer words. Of 88 equal bytes, only eight
are outside pointer storage. Each compiler slot points to a named
method or its section. Following the native addends in that order gives

| Slot | Role | VA | Bytes | Result |
| ---: | --- | --- | ---: | --- |
| 0 | alloc | 0x63ad6c0 | 402 | four differences outside fields |
| 1 | dalloc | 0x63ad680 | 57 | qualified |
| 2 | destroy | 0x63ad640 | 57 | qualified |
| 3 | commit | 0x63ad5a0 | 16 | qualified |
| 4 | decommit | 0x63ad5b0 | 16 | qualified |
| 5 | purge_lazy | 0x63ad5c0 | 16 | qualified |
| 6 | purge_forced | 0x63ad5d0 | 16 | qualified |
| 7 | split | 0x63ad590 | 7 | raw |
| 8 | merge | 0x63ad5e0 | 92 | three differences outside fields |

Dalloc and destroy call the same in_dss destination at 0x63b5f80
but tail-transfer to 0x63b6080 and 0x63c2450 respectively. The four
16-byte wrappers have distinct destinations. Alloc and merge both
reference 0x6728918, the same TLS offset −4264 and slow path 0x63ef8e0.
The two TLS loads become immediate moves. Three other opcode differences
are MOV to LEA with REX_GOTPCRELX fields. These are consistent with
linker relaxation. The raw instruction differences remain counted.

In the 231-byte arena_choose_huge candidate at 0x6364790, PC32 at +195
reaches 0x64da4b0 and PLT32 at +205 reaches 0x634ebb0. Three opcode
differences coincide with GOT load relaxations. Its arena vector address
0x65096c0 agrees with alloc. The startup load at 0x634ef17 also reaches
the configuration. The 957-byte malloc_init_hard_a0_locked hypothesis
differs substantially despite equal length. Its compiler field positions
are diagnostic only. The arena_init candidate is 253 vs 285 bytes.

## Limits and controls

Across twelve distinct FDEs, one raw, six qualified, five unmatched.
The seven successes have 165/185 raw and 153/153 outside compiler
fields. The comparison excludes only four bytes per relocation
(2 PC32, 4 PLT32, 22 GOTTPOFF, 42 REX_GOTPCRELX). No target-derived
placement. The log gives raw bodies, offsets, kinds, addends and
destinations where aligned. Controls reject shifted configuration and
array starts, all nine interior method addresses, and a commit/decommit
swap using transfer destinations. The other methods, startup mismatch,
exact native revision, linker settings, unwind bytes and runtime behavior
remain open. Next compare the allocator's arena_init under alternate
locked feature sets.

## Replay

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc/Cargo 1.95.0 and
Ubuntu GCC 13.3.0. Reuse the [Axum probe](../RE-002-i3929-elf-axum-zero/README.md)
build directories or build just their locked tikv-jemallocator 0.6.0
dependency. The checker reads the PIC objects of tikv-jemalloc-sys
0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.
Only the recorded data and function sections and relocation relationships
are compared. Debug paths are outside scope. Two fresh builds gave
identical reports. No captured execution.

```sh
p=research/work-items/RE-002-i3929-elf-arena-default
m=research/work-items/RE-002-i3929-h2-hyper-vendor-wave2/harness/w_h1429/Cargo.toml
for d in z7A z7B; do
    CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
      cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$m" \
        --target-dir "work/$d" -p tikv-jemallocator --lib -- -Cembed-bitcode=yes
    python3 "$p/check.py" "work/$d" >"work/$d.arena"
    cmp "$p/offline.log" "work/$d.arena"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## RR04 code-table self-pointers

The checker also recomputes the [RR04](../RE-002-i3929-rr04-data-and-executable-integration/README.md)
predicate on the full relocation table and decoded FDE starts. It
removes exact (slot, destination) pairs once each. The final ten lines
of the log give group counts and SHA-256 over sorted pairs of little
endian u64s. Reusing a slot or changing its addend fails the check.

| Evidence | Slots |
| --- | ---: |
| [Tracing metadata](../RE-002-i3929-elf-tracing-metadata/README.md) to DefaultCallsite vtables | 571 |
| [Error upcasts, HTTP switches, hardfork upcasts](../RE-002-i3929-elf-http-errors/README.md) | 166 + 21 + 2 |
| [Hyper upgrade](../RE-002-i3929-elf-upgrade-io/README.md) to AsyncWrite | 8 |
| [Axum static header](../RE-002-i3929-elf-axum-zero/README.md) | 1 |
| Default arena configuration | 1 |
| [clap DispOrder](../RE-002-node115-clap-anyarg-link/README.md) at 0x6406d88, 0x6406eb8 and 0x6406fe8 | 3 |
| [Presence pairs](../RE-009-node115-vtg-p-variants/README.md) at 0x648e5e0 and 0x648e5f0 | 2 |
| [NoSubscriber](../RE-002-node115-tracing-subscriber-link/README.md) at 0x64c72f0 | 1 |

All 776 slots have a family assignment. The first three rows reuse
the sibling reports and their separate compilation controls. The final
three reuse prior attributions and check the native headers and methods
again. This is a partition by data relationship. It includes structurally
inferred upcasts and repeated tables. It provides no new raw code credit,
complete method coverage, or whole-ELF identity claim.
