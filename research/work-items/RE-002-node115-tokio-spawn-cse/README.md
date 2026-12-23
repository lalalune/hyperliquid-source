# RE-002 #11389. Tokio task spawning at five future sizes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1. This is an offline comparison
of seven previously partial functions in the
[wave 2 census](../RE-002-i3929-harness-same-extent-wave2/).

## Why the address calculation matters

The [Tokio async probe](../RE-002-i11389-tokio-spawn-async/) found a
522-byte form that recomputes the address of the future in the closure.
Five 537-byte target functions instead retain that address in r15.
Two 663-byte targets use a base register for the second inline copy.
The earlier probes did not reproduce either choice.

The [new probe](probe.rs) calls the published `tokio::spawn`. The
232-byte job is from the [task core probe](../RE-002-i3929-p01-tokio-task-core/).
The other jobs retain arrays over a channel receive. Their sizes are
checked at compile time. They represent layouts. The original types,
outputs and code that spawned them remain unknown.

The saved Rust 1.95.0 ThinLTO bitcode computes the address of the
future at offset 16 twice for each job. One additional LLVM
`early-cse` pass on the entire codegen unit merges the two computations.
A separate `gvn` pass on the original module gives identical compiler
sections and field records for all six job sizes. A no-op pass gives
the original Rust compiler sections and fields. The three results
use the same LLVM 23.1.5 backend. The checker counts the address
computations in the LLVM IR before reading the node ELF. These are
reproduction settings. The original toolchain and pass sequence are
unresolved.

## Observations

Each row is one complete .text FDE. Direct counts compare unplaced
compiler code against #115. The future lengths follow the immediate
copy sizes or the inline load and store sequences.

| ELF start | Future | FDE | Previous direct | New direct | Outside fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x15c96a0 | 152 | 537 | 417 | 436 | 434/434 |
| 0x15c98c0 | 192 | 537 | 415 | 436 | 434/434 |
| 0x15ca0b0 | 648 | 537 | 398 | 436 | 434/434 |
| 0x15ca2d0 | 120 | 663 | 528 | 570 | 568/568 |
| 0x15ca570 | 232 | 537 | 408 | 437 | 434/434 |
| 0x15cac30 | 120 | 663 | 528 | 570 | 568/568 |
| 0x15caed0 | 648 | 537 | 398 | 436 | 434/434 |
| Total | | 4,011 | 3,092 | 3,321 | 3,306/3,306 |

The [comparison](records.json) retains every prior and current
difference offset. All 171 compiler relocation records have identical
offsets, kinds, widths, addends and relaxations to the old candidates.
The 705 masked bytes comprise 684 field bytes and 21 bytes of
register-preserving TLS instruction rewrites. Each function has one
R_X86_64_GOTTPOFF initial-exec to local-exec relaxation. The existing
`byte_progress.compare` checks all three bytes before the four-byte
displacement in both instructions. All seven native TLS offsets are
-0x1130. All 229 previous literal differences are resolved.

The checker decodes all 171 references, checks repeated closure drop
destinations, ELF function starts, GOT and PLT bindings, initial task
ID and the three embedded Tokio source locations. For example the
232-byte job at 0x15ca570 reaches the task core drop at 0x15ba640.
These are destination checks. The other generic jobs can have different
destructors and scheduler callees. The [unplaced compiler pool](bodies.bin)
deduplicates five bodies. No field has been filled from the capture.
Final placement, callee identity, exception data, the library as a whole
and the full ELF remain open. No fully raw-equal window is claimed.

Every individual non-field byte flip, TLS instruction byte flip and
field omission fails, as do all 15 wrong-size future substitutions
among equal-length compiler sections. The 80-byte future still
produces 679 bytes before and 678 after optimization against the
511-byte FDE at 0x15c94a0. The [wave 3](../RE-002-i3929-harness-same-extent-wave3/)
candidate and that window remain unchanged.

## Offline replay

Use Linux x86-64, Rust 1.95.0, LLVM 23.1.5 (`opt`, `llvm-dis`,
`llc`), Python 3.14 and pyelftools 0.33. Use the original locked P01
release dependencies from the [paired build](../RE-002-node115-hashbrown-hyper-resolver-tcp/),
including Tokio with full features, signal-hook-registry 1.4.8 and
tikv-jemallocator 0.6.0. The paired preparation step pins the cached
crate archives and patch inputs. Neither captured nor probe executables
run. From the repository root, run

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-resolver-tcp
here=research/work-items/RE-002-node115-tokio-spawn-cse
(cd "$here" && sha256sum -c MANIFEST.sha256)
mkdir -p work
dir=$(mktemp -d "$PWD/work/spawn-cse.XXXXXXXX")/candidate
archive=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name hyper-0.14.16.crate -print -quit)
python3 -B "$p/rebuild.py" "$dir" --prepare "$(dirname "$archive")"
CARGO_TARGET_DIR="$dir/target" RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --locked --offline \
    --manifest-path "$dir/harness/Cargo.toml" --release
python3 -B "$here/rebuild.py" "$dir"
```

[rebuild.py](rebuild.py) compiles with Rust 1.95.0, opt-level 3,
overflow checks, 12 codegen units, `-Clto=thin -Csave-temps`. It selects
the single module containing the spawn definitions and performs three
independent lowerings from the same `.rcgu.thin-lto-after-pm.bc` input.
The exact pass pipeline is

```sh
for pass in no-op-module early-cse gvn
do
    opt -passes="$pass" "$bc" -o stage.bc
    llc -O3 -filetype=obj -trap-unreachable -no-trap-after-noreturn \
        -x86-relax-relocations=false -relocation-model=pic -function-sections \
        -data-sections -o "$pass.o" stage.bc
done
```

[Offline output](offline.log) includes the retained length control
and repeated compilations in separate temporary directories.
