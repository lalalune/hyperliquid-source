# RE-005 #3912 · Exception tables for OrderAction and SetGlobalAction clones

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c46f43fc0e5afb0a7209083e0039c82aabd73194`. Static comparison only.
Can the registered Rust clones reproduce which calls have cleanup pads?

The [payload probe](../RE-001-i3912-payload-clones/) at
`a81598aa1e11c893a6b45b247005a978e20b395b` established four code windows.
None of their starts occurs in the RE-002-node115-unwind-comparison results
or prior ledger, RE-002-i11364-build-variants results, or the newer
RE-002-i11364-unwind-sweep-w1 results. The five focused fp-action-wire rows
including trailingStop are unchanged on local origin/main at
`f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e`. The seed list is empty.
No network or live PR queries. No registry, progress or gate change.

## Evidence

Change types: non-ui

Proof of change: [Raw records](records.json) bind four compiled exception
sections to the actual FDEs. All **192/192 bytes** match unmasked, including
180 parsed bytes and 12 zero alignment bytes. There are two distinct input
sections mapped to four target copies. All addresses are ELF VAs.

| Payload | Caller E8 | Clone | FDE | LSDA | LSDA bytes | FDE after placement |
|---|---|---|---|---|---:|---|
| SetGlobal | 0x3d187d4 | 0x3d1e300 | 0x1259c24 | 0x3042bc | 56 | padding |
| SetGlobal | 0x51f6184 | 0x51fece0 | 0x13315a8 | 0x3970f8 | 56 | padding |
| Order | 0x5b3eeff | 0x5b4aa60 | 0x13bc43c | 0x3f5a50 | 24 | exact |
| SetGlobal | 0x5b3f205 | 0x5b55cf0 | 0x13be534 | 0x3f7044 | 56 | padding |

The verifier searches .eh_frame_hdr and decodes the actual FDE PC and range.
It follows the caller's RIP-relative table, signed slot 14 or 25, input
advance by eight and direct call. Names follow the probe and
[variant map](../RE-010-action-serialize-tag-dispatch-115/variants.tsv).
For this digest subtract 0x1000 for .text file offsets. Header, frame,
.rodata and exception VAs equal file offsets.

**Observation.** Each LSDA row in records.json gives start, length, pad,
action and enclosed call offsets in decimal from the clone entry. All
27 rows start and end at instruction boundaries or the function end.
For SetGlobal, calls +75/+89 and unwrap failure +422 lead to +513.
Allocation errors +438 and +454 lead to different pads +494 and +462.
Only the latter path tests whether to free the earlier buffer via +486.
That sdallocx call lies outside every row in all three copies. The map
drop at +500 has action 1 (filter −1) and pad +507 calling panic_in_cleanup.
Order covers all eight calls. Of its three handle_error calls only +273
has a nonzero pad, +523, which checks the stack flag at [rsp+12].
The direct destinations and GOT slots are recorded separately. The
deallocation slot 0x64df4a0 resolves by RELATIVE to 0x635de30.

**Inference.** The later SetGlobal allocation can require an extra cleanup
before the map drop. The omitted call and a row with pad zero are distinct
encodings. No claim about executed panic or allocator behavior.

## Implementation and comparison

Rust 1.95.0, locked release ThinLTO, overflow checks and tikv-jemallocator
0.6.0. Complete STT_FUNC bytes must reproduce the registered bodies.
1,957/2,157 raw code bytes match. All 1,933 bytes outside the 56 four-byte
PC32, PLT32 or GOTPCREL fields match. Each addend is −4. No new code credit.
Code edges list field offset, kind, object symbol and target destination.

The object FDE must relocate to that same section and its own LSDA.
Place the CIE back-reference at +4, PC at +8 and LSDA at +17 using target
layout. The common 32-byte zPLR CIE at 0x103d604 matches after placing
its +19 indirect personality reference. The object's DW.ref slot has an
absolute relocation to rust_eh_personality. Node slot 0x64efa28 resolves
to 0x5cad7b0 by RELATIVE. Order matches all 84 FDE bytes after placement.
SetGlobal ends its object's .eh_frame. Its 88-byte FDE has four additional
trailing zero bytes and the corresponding length difference versus each
84-byte target. The strict comparison failed here. Both forms are retained
and those three results stay classified as padding.

Test results: The default and v0 builds reproduce the same selected raw
CIE, FDE and LSDA bytes with shared locked dependencies. Each rejects
16/16 controls, flipping a CIE rule, FDE rule and pad byte per window
and redirecting each FDE to another LSDA, including identical copies.
One codegen unit yielded 454 and 2,998 bytes instead of 555 and 534.
Both extents are rejected. The allocator's two cfg warnings are retained.

Runtime logs: [Offline build excerpts and full verification](validation.log)
include versions, commands and hashes. Neither probe nor node ran.

## Reproduce

Run Bash from repository root with the local toolchain and Python Capstone
5.0.7. Use a fresh target directory to keep builds separate. The first
build alone suffices for the raw record replay.

```bash
set -euo pipefail
P=research/work-items/RE-005-node115-i3912-pair-b
Q=research/work-items/RE-001-i3912-payload-clones
mkdir -p work/i3912-pair-b
W=$(mktemp -d work/i3912-pair-b/replay.XXXXXXXX)
export TMPDIR="$PWD/$W" CARGO_HOME="$PWD/$W/cargo-home" CARGO_TARGET_DIR="$PWD/$W/build"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
sha256sum artifacts/node/115/hl-node
(cd "$Q" && sha256sum -c MANIFEST.sha256)
(cd "$P" && sha256sum -c MANIFEST.sha256)
for mode in first second third; do
    flags=()
    case "$mode" in
        second) flags=(-Ccodegen-units=1) ;;
        third) flags=(-Csymbol-mangling-version=v0) ;;
    esac
    cargo +1.95.0 rustc --release --locked --offline -j 1 --manifest-path "$Q/probe/Cargo.toml" \
        --bin payload_clones_probe -- -Csave-temps "${flags[@]}"
    mkdir "$W/$mode"
    for f in "$CARGO_TARGET_DIR"/release/deps/payload_clones_probe-*.payload_clones*.rcgu.o; do
        if [[ ! -f "$W/first/${f##*/}" && ! -f "$W/second/${f##*/}" ]]; then
            cp "$f" "$W/$mode/"
        fi
    done
done
python3 -B "$P/verify.py" "$W/first"
python3 -B "$P/verify.py" "$W/first" "$W/second" "$W/third"
```

To regenerate records use `python3 -B "$P/verify.py" "$W/first" --record`.
The default replay compares the saved JSON exactly, including symbol names.

## Results and limitations

The separate 0x46d4190 check reuses the stored candidate and its 61 object
fields. It still has 900 unequal bytes outside those fields, first at
0x46d41cc. No mask credit or new build for that function. Repository-wide
checks belong to the coordinator. Helper bodies, all incoming edges,
original layout and whole-component identity remain open. Next determine
which neighboring function follows SetGlobal in its original codegen unit
and whether compiling them together reproduces the 84-byte FDE.
