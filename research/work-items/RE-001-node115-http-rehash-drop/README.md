# RE-001 #3929 · HTTP pool rehash cleanup at 0x154d210 and 0x154d270

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e513b96f88. Two complete .text FDEs in empty S3 rows
2562 and 2565, foundation allocation, dependency rust-core.

## Observations

The [drop-slot search](../RE-002-node115-core-drop-forward-thunks/)
correctly rejected both candidates. Neither has a RELATIVE slot.
Each address is materialized with a RIP-relative LEA and stored in
a stack record. [Records](census.json) preserve both byte sequences.

| ELF VA range, end excluded | Parent | LEA | Stride | Cleanup call | Tail |
|---|---|---|---|---|---|
| 0x154d210..0x154d215 | 0x1557920 | 0x1557ce5 | 80 | 0x155802e | 0x154f130 |
| 0x154d270..0x154d275 | 0x1558b60 | 0x1558f25 | 72 | 0x1559256 | 0x154f000 |

Both records have rbx at rsp+32, callback at +40 and stride at +48.
Both cleanup paths pass rsp+32 to 0x154eee0. It loads the callback
from +8 into r14 and stride from +16 into r12 and calls r14 at
0x154ef56. The two tail targets reproduce the earlier full tuple
destructors for HTTP scheme/authority and respectively a VecDeque of
oneshot senders (290/342 raw) and Vec of idle clients (257/301 raw).
The checker replays the original unplaced comparisons behind the
current registry entries. Neither helper gets new credit.

## Inference and controls

Two [Rust probes](pool.rs) in one object expose the entry destructors
and reserve capacity. Each reserve_rehash takes the address of a core
FnOnce::call_once shim with PC32 and passes it and the corresponding
stride to rehash_in_place. The probe uses String as a dropping element
to preserve the container layout. The actual element names come from
the earlier tuple symbols. The probe leaves rehash_in_place out of line.
Its 182-byte guard differs at 18 offsets recorded in [offline.log](offline.log).
The guard, parents and element layouts remain open.

Each compiler section is five bytes, including a single PLT32 at +1,
width four, addend -4. Both have 3/5 raw, 1/1 outside the field.
The sole opcode has little distinguishing power. Swapping siblings
passes masking but fails both stride and jump destination. A bit flip
at the opcode fails comparison, one at each masked byte fails the
decoded destination. CIE and CFA match, no LSDA, shortening to four
fails. No full placement, exhaustive caller census or identity claim.
Next compare the entire inlined reserve_rehash paths with ThinLTO.

## Reproduce

From the root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. Two locked HTTP 0.2.12
dependency builds use the h2 tracing harness. Static only.

    p=research/work-items/RE-001-node115-http-rehash-drop
    m=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/http-rehash.XXXXXXXX)
    for d in "$w/a" "$w/b"; do
      CARGO_TARGET_DIR="$PWD/$d" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$m" --offline --locked --release -j4
      bash "$p/build.sh" "$d"
    done
    python3 -B "$p/census.py" "$w/a/pool.o" "$w/b/pool.o" >"$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial capture adds --write to census.py and --register to register.py
then runs make catalogue. No captured binary or probe is executed.
