# RE-002. MessagePack Result destructor layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The 43 existing Rust core candidates covered 3,574 bytes. The original
compiler outputs agree directly at 2,811 positions. New [compiler
output](bodies.bin) agrees at 2,922 and at all 2,866 positions outside
the original 177 relocation fields. All 111 corrected positions lie
outside the fields. None of the 43 bodies matches literally.

| Prior census | FDE size | Count |
| --- | ---: | ---: |
| [Wave 3](../RE-002-i3929-harness-same-extent-wave3/) | 66 | 17 |
| [First wave](../RE-002-i3929-harness-same-extent-census/) | 83 | 1 |
| First wave | 87 | 9 |
| First wave | 91 | 11 |
| First wave | 117 | 5 |

## Compiler observations

Two independently authored probes instantiate Rust's actual
`Result<T, rmp_serde::decode::Error>` destructor. Both use the locked
Wave 20 A rmp-serde 1.3.0 and tikv-jemallocator 0.6.0 dependencies.
They retain function pointers without invoking any destructor. The
[enum probe](choices/probe.rs) varies the number of variants from two
through 24. Fourteen FDEs agree for two variants, two for three and
one for twenty. The [vector probe](vectors/probe.rs) varies element
width, preceding fields, Vec, VecDeque and aggregate cleanup. These
are compile-only payload stand-ins. The application types are unknown.

[Replay](rebuild.py) produces 26 profiles and extracts 2,012 functions
before reading the target. [Trials](trials.tsv) summarize each native
body against every profile. Of 14,477 same-length comparisons, 326
qualify, counting duplicate compiler instances and layout aliases.
The selected four-unit builds retain either the decoder error trait
object or, for `0x1888240`, a vector of I/O errors. When several
compiler symbols in the selected profile qualify, replay requires
identical bytes and records a shortest symbol. The 26 distinct bodies
occupy 2,299 bytes. Repeated bodies share source offsets.

## References and negatives

[Records](records.json) contain each original record, its preserved
rejection and the current comparison. Both source hashes, the native
hash, all four-byte RELA definitions and each destination are checked.
Only relocation symbol names were added to the prior field descriptions.
No compiler byte is rewritten.

In the 42 wrappers using `0x3025e80`, the code forms a reference to
the stored I/O error. The remaining wrapper at `0x1888240` loads a
word and calls `0x189e140`. For each wrapper, all seven jump-table
arms must equal the compiler's parent-relative offsets. All 74
deallocation references reach the same jemalloc slot and addend.
The 209-byte and 206-byte I/O helpers qualify in other units from
the same compiler runs. Replay checks their allocator references
and unwind imports. The wrapper units themselves refer to 173-byte
and 170-byte alternatives. Both shorter functions are retained as
length failures. The 17 other tail jumps reach distinct payload
FDEs, all with different lengths from the probe's enum destructors.
The entire call graph and original build remain unresolved.

Single-byte controls cover all 3,574 source positions, 1,204 jump
table bytes and one redirection per relocation. Existing IDs retain
their full prior candidates. The two [typed wrappers](../RE-002-node115-result-drop-glue/)
and their payloads are outside this set. These layout matches do not
resolve their packet's outstanding payload identities. No new window,
first-party attribution, literal byte match or gate follows.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-rmp-result-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/rmp-result-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
