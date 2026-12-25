# RE-002 #3929 · signal-hook-registry cleanup at the Tokio boundary

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout `668936e31c520e6c4940a0b963c5bbdc6ecee29a`. Static only.

## Findings

The coordinator can consider six disjoint data intervals (456 bytes).
The catalogue has no overlapping node115 data rows at this revision.
All four text bodies already have exact linked rows. No new text or gate credit.

| Function VA | Object text differences / size | .eh_frame VA + size | Raw frame differences | .gcc_except_table VA + size |
|---|---:|---|---:|---|
| handler 0x5c67560 | 61 / 1343 | 0x13cb88c + 80 | 11 | 0x3fe658 + 48 |
| register_sigaction_impl 0x5cdbf20 | 324 / 3700 | 0x13d1cf4 + 84 | 11 | 0x4026c8 + 140 |
| Once closure 0x5cdf460 | 12 / 130 | 0xfe58b0 + 52 | 7 | absent |
| vtable shim 0x5cdf630 | 11 / 130 | 0xfe5984 + 52 | 7 | absent |

The two callers have identical compiler text and relocations, so their names
follow object order and could be exchanged on this evidence. Their E8 calls at
0x5cdf48c and 0x5cdf65c reach the same registration FDE. Neither caller
has a local exception table. Both registry tables match verbatim, including
action bytes and padding. The 27 call-site rows select 14 distinct nonzero
landing pads. [Offline output](offline.log) lists protected ranges with pads,
exclusive ends and reachable direct calls or GOT slots.

* The handler's indirect call through [rax+40] at 0x5c67834 falls in
  0x5c67831..0x5c67837. Its cleanup enters 0x5c67a78 and jumps to 0x5c67a7a.
  Two locked decrements at 0x5c67a81 and 0x5c67a8b precede the call through
  0x64e0588 (compiler panic_cannot_unwind). This is consistent with releasing
  the two HalfLock read guards for registry and fallback before termination.
  A different range at 0x5c67a37 selects UD2 at 0x5c67a97 directly.
* Registration's 0x5cdcb8b..0x5cdcb9b selects 0x5cdcd16. This pad passes
  0x64fffa8 then 0x64fff80 to 0x5cdd0d0 with the RawTable drop at 0x5cf01a0
  between them. The compiler names and registered helper support inner
  fallback then outer registry write-guard cleanup. The resume stub
  0x63f0a50 jumps through the dynamic _Unwind_Resume slot. Three action-1
  ranges protecting cleanup itself select two calls through 0x64df4c0
  (panic_in_cleanup). Reachability follows both conditional edges without
  value propagation. No actual exception, signal delivery or runtime
  feasibility of every path is asserted.

## Basis and limits

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) records only
src/lib.rs and [provenance](../RE-002-build-provenance/provenance-115.json)
also lacks a path version. The [earlier probe](../RE-002-node115-tokio-enter-guard-link/)
distinguished 1.4.2 from 1.4.8 by source locations. This rebuild reuses that
locked public probe (signal-hook-registry 1.4.2, Tokio 1.53.1 full, libc
0.2.191, tikv-jemallocator 0.6.0, ThinLTO, opt 3, overflow checks on).
Cargo.lock SHA-256 is 25624361b2cb3e2b672f7accfad82dc626b5f6880bcc7e8baec10a03f2ef8ead.
The 1.4.2 archive matches a9e9e0b4211b72e7b8b6e85c807d36c212bdb33ea8587f7569562a84df5465b1.
No private delta is required here. Actual node build pins, private edits
elsewhere and unique source identity remain unknown.

[objects.json](objects.json) retains compiler text, frame and exception hex
and ELF RELA tuples (offset, type, symbol or section, addend). Frame offsets
are relative to each record. Text differences are confined to relocation
fields. The two registry raw hashes and counts reproduce the
[earlier comparison](../RE-002-node115-signal-registration-link/linked-comparison.json).
This check does not independently place all 138 text fields. No text is patched.
The two included MIT notices cover the upstream crate excerpts.

The verifier uses .eh_frame_hdr keyed by registered text starts. The next
physical indexed FDE independently supplies the shared CIE and, for each
registry body, the following LSDA start. Subtracting the compiler table size
predicts the current LSDA assuming contiguous layout. The TSV cross-checks
these predictions. The FDE comparison computes the backward CIE distance
and ELF PC32 references to code and LSDA. All 36 raw differences disappear
with no masks. Shared CIE contents, personality binding and header bytes
receive no credit. Full-body decoding checks branch and pad boundaries.
Controls corrupt four frame references and redirect each first protected
range to another real pad while retaining parseable tables. All six fail
exact comparison. Initial decoding incorrectly required a positive type
entry for the negative filter and assumed every pad ended in a call.
The observed filter and direct trap are preserved.

## Replay from repository root

Only this packet changes. verify.py extracts or checks objects.json and
replays offline.log. MANIFEST.sha256 covers all other packet files.
Used rustc 1.95.0 (59807616e, LLVM 22.1.2), Capstone 5.0.7 and pyelftools 0.32.
The first build populated missing locked public inputs. Offline replay of
the saved excerpts needs no Cargo cache.

```sh
set -eu
P=research/work-items/RE-002-node115-dep-vendored-crates-signal-hook-registry-proof
B=research/work-items/RE-002-node115-tokio-enter-guard-link
mkdir -p work/shr
make doctor >work/shr/doctor 2>&1
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" >work/shr/replay
cmp work/shr/replay "$P/offline.log"
export CARGO_TARGET_DIR=$PWD/work/shr/build CARGO_BUILD_JOBS=2 RUSTFLAGS=-Csave-temps
# First build if locked archives are missing
cargo +1.95.0 build --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$B/probe/Cargo.toml"
sh "$B/compile.sh"
python3 "$P/verify.py" "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps" >work/shr/objects.json
cmp work/shr/objects.json "$P/objects.json"
git diff --cached --check
```

The initial build and make verify passed on 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Boat subsequently synced to the tested checkout above. There, make doctor
and isolated replay passed. Running `make verify >work/shr/verify-final 2>&1`
failed in verify_packets on the independent RE-001-node115-lu-bintableinit-caller-6sites
manifest for tools/node115_lu_bintableinit_caller_6sites.py. The committed
tool hashes to b2a273547e6a1739ebb1b4c769e2949aa52645d870e5741fbba64841d4e11c92.
No changes to that tool or packet. Full suite and integration remain with the reviewer.
