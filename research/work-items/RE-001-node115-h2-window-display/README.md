# RE-001 #3929 · Which formatter is at 0x17a6b40?

Foundation allocation, vendored-crates dependency. Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7654decf3e. Static only. This is the remaining six-byte
empty S3 row below 0x28ffab0 after the
[ABCI methods](../RE-001-node115-abci-leaf-forwarders-2/).

## Evidence

The complete .text FDE [0x17a6b40,0x17a6b46) in ELF VAs is
`ff 25 9a 97 d3 04`. The six bytes alone cannot distinguish this from
many other tail jumps. The destination slot 0x64e02e0 has a RELATIVE
addend of 0x1688c00. That helper loads a dword at 0x1688c09, negates
its copy and conditionally selects the magnitude. Its 276 bytes equal
the stored linked core Display body in the
[sysroot comparison](../RE-002-node115-sysroot-shared-bindings-link/).

The caller evidence identifies the wrapper. The [locked h2 harness](../RE-002-i3929-h2-tracing-log-census/)
uses h2 0.3.26 (MIT), tracing 0.1.41 with log and log 0.4.35 capped
at off. Each of seven complete rebuilt caller bodies agrees with the
previously measured hashes and passes comparison against #115 outside
its recorded relocations. Each object has a GOTPCREL for the exact
same Window Display symbol. At each corresponding instruction the
target loads 0x64e2440, whose RELATIVE addend is 0x17a6b40. The
[log](offline.log) lists caller starts, load sites and bytes. These
are set_target_connection_window, assign_capacity, Stream::send_data
and the four FlowControl window update routines. See [census.json](census.json)
for exact names, offsets, relocations, hashes and frame programs.

## Implementation and controls

Both ThinLTO builds emit the same six-byte STT_FUNC for
`<h2::proto::streams::flow_control::Window as core::fmt::Display>::fmt`.
Its only relocation names the same core formatter as the helper
comparison. The initial object bytes are `ff2500000000`. Two of six
bytes match raw. Both stable bytes match outside R_X86_64_GOTPCREL
at +2, width four, addend -4. Flipping either stable byte fails
comparison. Each masked byte flip passes the masked comparison but
redirects the slot. The CIE/CFA check succeeds with no LSDA and
rejects a shortened five-byte frame.

## Reproduce

From the root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). The harness uses
release optimization level 3 and checked overflow. Only cargo fetch
requires the registry if the locked dependencies are missing.

    p=research/work-items/RE-001-node115-h2-window-display
    m=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 fetch --locked --manifest-path "$m" --target x86_64-unknown-linux-gnu
    w=$(mktemp -d work/h2-window.XXXXXXXX)
    for d in "$w/a" "$w/b"; do
      CARGO_TARGET_DIR="$PWD/$d" RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$m" --offline --locked --release -j4
    done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/replay"
    diff -u "$p/offline.log" "$w/replay"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to census.py and --register to
register.py followed by make catalogue. Only the one dependency FDE
receives credit. No runtime behavior, exact original dependency graph,
complete callers, other tracing data, linked placement or full identity
gate is claimed. Next compare other unresolved format arguments of
the same tracing sites.
