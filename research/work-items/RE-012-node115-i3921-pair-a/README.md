# RE-012 · #3921 · Can Rust reproduce the complete extraAgents reader?

**Yes, for one 262-byte Info API code window after relocation.** Linux x86-64
node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `c46f43fc0e5afb0a7209083e0039c82aabd73194`. The shared checkout
advanced to `ad09a43daae7968257e53642b9a83bf38569deaf` for the final replay.
Both revisions list 576 first-party Info API windows and separately exclude
this extent mismatch. The seed catalogue is empty. The prior
[registry entry](../RE-012-node115-m-info-api-a/candidate.json) remains unchanged.

## Reproduce

Run at the repository root on Linux x86-64. The verifier needs the installed
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python (tested on 3.14.10), Capstone
5.0.7 and the checked-in helper evidence. No Cargo dependencies or lockfile
are needed for this isolated object. Only locally compiled synthetic tests run.
Scratch goes under `work/i3921-pair-a/`.

```sh
set -eu
p=research/work-items/RE-012-node115-i3921-pair-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --edition 2015 --check "$p/reader.rs"
python3 -B "$p/verify.py"
```

## Evidence

- Change types: non-ui
- Test results: [Offline validation](validation.log) records the exact commands, compiler, two identical objects, five passing fixtures and eleven rejected corruptions. The coordinator owns repository-wide checks.
- Proof of change: [Raw records](records.json) preserve the previous 263 bytes, the no-hints build, the new object body, every relocation, target disassembly, placed result, FDEs, LSDA, callers and helper hashes.
- Runtime logs: [validation.log](validation.log) covers static comparison and synthetic fixtures. No captured executable ran.

All addresses are unrebased ELF VAs with exclusive ends. The
[request 17 projection](../RE-012-info-extra-agents-fold-115/README.md)
supplies the route attribution. Decoding `0x2a4f580..0x2a4fc4b` again finds
calls at `0x2a4f6d1` and `0x2a4f80c` into `0x2b7c650..0x2b7c756`.
FDE `0x1186110` supplies the range. All 262 bytes decode, including the return
at `0x2b7c740` and the cleanup path starting at `0x2b7c741`. The object
and target agree on 43 bytes of frame instructions including padding and
the 20-byte call-site table at `0x26a240`. The CIE reference, PC and LSDA
pointer require placement and are excluded from that frame comparison.

| Call VA | RELA field offset | Kind | Checked binding |
|---|---|---|---|
| 0x2b7c668 | +0x19 | PLT32 | IndexMap get 0x4716a30 |
| 0x2b7c68e | +0x40 | GOTPCREL | 0x64df498 → raw_vec handle_error 0x141e264 |
| 0x2b7c6bf | +0x71 | GOTPCREL | 0x64df480 → _rjem_malloc 0x6355830 |
| 0x2b7c6d5 | +0x87 | GOTPCREL | 0x64df498 → raw_vec handle_error 0x141e264 |
| 0x2b7c71c | +0xcd | PLT32 | row fold 0x294a930 |
| 0x2b7c749 | +0xfa | PLT32 | vector drop 0x23124e0 |
| 0x2b7c751 | +0x102 | PLT32 | _Unwind_Resume PLT 0x63f0a50 → JUMP_SLOT 0x64ee178 |

The verifier binds by compiler symbol using the prior reader and fold
evidence, independently decodes the target calls and checks both RELATIVE
slots and the PLT import. For the five local destinations it rechecks the
existing registry source bytes against complete #115 FDEs, placing the
fold's four recorded fields. Those helpers receive no new credit.

## Implementation and comparison

[reader.rs](reader.rs) adapts the [earlier MIT model](../RE-012-node115-m-info-api-a/reader.rs).
It retains the map offset 0x46a8, a valid borrowed slice of 56-byte inputs,
64-byte output rows, a length guard and cleanup on unwind. A miss returns
(0,8,0). Empty hits still call the fold. The unsigned size check uses
0x7ffffffffffffff8. One Result carries the failure alignment, zero for
excessive size or eight for null allocation. Both cases pass the shifted size.
The allocator and failure imports use their previously identified symbols.

Two `cold_path` hints on miss and bounded allocation reproduce block order
and register allocation, including the short `jbe` at 0x2b7c68a. These are
layout choices. No branch frequency or original source annotation is inferred.
Removing both while keeping the other changes gives the old 263 bytes exactly.

| Complete reader | Raw equal bytes | Outside RELA | Placed equal bytes |
|---|---:|---:|---:|
| Previous Rust, 263 vs 262 | unequal extents | excluded | excluded |
| New Rust, 262 vs 262 | 234/262 | 234/234 | 262/262 |

[reader.bin](reader.bin) is the unlinked STT_FUNC. Each field is a zero
four-byte operand in that object. Placement writes signed little-endian
`binding VA - 4 - field VA` using the actual RELA addend. No other masks,
padding or truncation. Among 157 header-indexed 262-byte FDEs only this
reader matches outside the fields. The selected denominator is one window,
zero raw-equal, one relocation-qualified only and zero unmatched.

Controls shift each of the seven destinations separately by one and flip
one bit at +0x11, +0x3a, +0x95 and +0xf1 separately. Each fails equality.
The pinned prior test module exercises miss, empty hit, two rows, null allocation
and partial initialization followed by unwind. Overflow is checked statically.

## Results and limitations

This is an object comparison with explicit call bindings. The three local
Rust wrappers stand in for separate lookup, fold and drop implementations.
Their placement uses established helper addresses, without a complete linked
build or proof of original type names, allocator ABI, personality, exception
routing or live API behavior. No registry edits or acceptance gate requested.
Next, can one linked Rust build supply those three local functions and
preserve this reader's layout and unwind metadata?
