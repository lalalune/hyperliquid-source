# RE-002 #3929 Rust std sync on Linux x86-64 node #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8d937f7e7fdb51b859b17a612e625be1f04f3457. Foundation, rust-std.

## Result

RE-002-node115-std-census already registered node115-std-5c844a0 and
node115-std-5c847a0. RE-002-node115-std-futex-source left the wake
diagnostic open and did not include the reader in its three functions.
The new replay resolves all ten four-byte fields in those two census
windows. Each unlinked body differs in 16 byte positions. After placement
all 405 + 215 bytes match without masks. Coordinator candidates for
relocation qualification only, zero additional implementation bytes.

| Entry | Observed diagnostic | Location in sys/sync/rwlock/futex.rs | First panic destination |
| --- | --- | --- | --- |
| read_contended 0x5c844a0 | too many active read locks on RwLock | 143:13 | panic_fmt 0x1680e80 |
| wake_writer_or_readers 0x5c847a0 | assertion failed: is_unlocked(state) | 270:9 | panic 0x1680e60 |

Both messages occupy 36 bytes. The reader passes 73 in esi. Wake passes
36 and core panic computes twice that plus one before calling panic_fmt
through the reader's slot 0x64df6b8. This explains the different immediate
values. The reader loads syscall and __errno_location via r12 and r13.
Wake calls and tail-jumps through the same syscall slot 0x64e06b8.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar 2.42, rustc +1.95.0 x86_64-unknown-linux-gnu. Commands below. Tested commit supplied in submission.
- Proof of change: Both redirected diagnostic operands fail byte replay even though the substitute points to a valid message of equal length. The two core callees also match all 18 + 44 bytes after two relocations.
- Runtime logs: [Static offline replay](offline.log). No captured code executed.

Run from root with the #115 FDE index installed.

```sh
set -e
d=research/work-items/RE-002-node115-dep-rust-std-sync-proof
python3 "$d/verify.py" >work/sync-replay.log
cmp "$d/offline.log" work/sync-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Replay the published MIT/Apache-2.0 Rust objects from census-pinned
archives. The log records archive and member hashes. Recheck FDE PC and
extent against the ELF with the shared zR CIE and signed PC-relative
encoding. Walk direct branches from entry, admitting both conditional
edges and call fallthrough. Require reachable RIP operands for each
relocation. For PC32 use explicit candidate data addresses verified by
object section contents, including the 24-byte location records and
their R_X86_64_64 file references resolved via target RELATIVE addends
to the same 88-byte path. For GOTPCREL use GLOB_DAT symbol names or
the unique GOT RELATIVE slot for the compared Rust callee. Apply
destination + addend − field VA to the object. Only the final four
bytes of the 29-byte rust_begin_unwind wrapper remain excluded. Its slot
0x64ec5d8 leads to 0x5c78380 whose handler identity remains unchecked.

## Provenance and limits

The ELF comment agrees with RE-002-node115-vendor-inventory on rustc
1.95.0 and LLD 22.1.2. Both path objects agree with RE-002-build-provenance
on 59807616e1fa2540724bfbac14d7976d7e4a3860. None of the eight observed
fork directories identifies std. Published object compatibility supports
stock code here. It cannot distinguish a matching rebuild, exclude private
edits elsewhere or recover the node's Cargo graph, flags or LTO settings.
This is object replay without recompilation. Static edges do not prove
runtime feasibility, libc provider selection or panic handling behavior.
No gate or registry changes.
