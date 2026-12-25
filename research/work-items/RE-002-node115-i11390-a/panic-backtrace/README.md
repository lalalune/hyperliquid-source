# RE-002 #11390 · Backtrace switch and lock release

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9272d9e5ce0b3b91b9144686588480286aab0624. All addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two offline replays agree using Python 3.12.3,
pyelftools 0.33, GNU ar 2.42 and rustc 1.95.0 (59807616e).
The first shared catalogue check at 925dbd3b8c05 reported stale
research/catalogue/components.json. No catalogue edits here.

    d=research/work-items/RE-002-node115-i11390-a/panic-backtrace
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log includes the digest of replayed panic-cursor,
five RELATIVE bindings, raw and placed images, individual relocation
operands, switch offsets and exception records. Static only.

Proof of change: The two default-hook branches after Cursor formatting
load the same table at 0x947e6c. Object section 485 references section
483 at block offsets 161,217,273,317 after removing the slot bias.
Matching the format-tag stores, atomic exchange and cleanup in the
ThinLTO object yields offsets 148,203,258,301. Adding the closure VA
and subtracting the table VA reproduces all four signed entries.

| Index | Destination | Observed action |
|---|---|---|
| 0 | 0x5c81200 | format tag 0 via callback slot 0x64ec6b0 |
| 1 | 0x5c81237 | format tag 1 via the same callback |
| 2 | 0x5c8126e | exchange zero into 0x64fe400, emit note only if previously set |
| 3 | 0x5c81299 | go directly to guard cleanup |

## Implementation and comparison

Reused MIT OR Apache-2.0 sysroot libstd and rt_tokio_tls_net ThinLTO
census (opt-level 3, overflow checks on, save-temps), no new build.
Computed S+A-P without masks. Closure GOTTPOFF becomes an immediate
with observed thread offset -1064. Six lock references in section
1422 agree with the two guard drops on storage 0x6500080, including
two poison reads at +4. Both lock and guard consult count storage
0x6500090 and slow path 0x5c9f140. Three result drops reach the
same Error cleanup via the conditional tail at 0x5c731f4.

| FDE start | Function or observed role | Raw | Placed |
|---|---|---:|---:|
| 0x5c8116c | hook closure | 280 | 355 |
| 0x5c9d130 | backtrace lock | 72 | 99 |
| 0x5c843b0 | contended futex | 225 | 231 |
| 0x5c74d60 | guard release | 91 | 100 |
| 0x5c731f0 | result drop | 9 | 11 |

The cleanup-only LSDA encoding first reproduces section 483's original
table. Applying that rule to the compiled ThinLTO blocks protects
[0x5c811bc,0x5c81299) with landing pad 0x5c812b5. It releases the
guard and resumes unwinding. The remaining range has no landing pad.
Original block offsets fail on the target. Every byte of the switch,
placed closure, lock and predicted LSDA has a bit-flip control.
Other helpers check endpoints and relocation sites.

## Results and limitations

677/796 raw and 796/796 placed. These are existing text windows.
Controller should check overlap for 148 helper FDE bytes, 16 switch
bytes and 16 LSDA bytes including padding at 0x3feedc. The LSDA
is a structural prediction. The 100-byte guard also has a Vec
monomorphization in section 186. Its use here demonstrates shared
cleanup behavior without establishing a unique generic type.
TLS placement, runtime imports and complete panic behavior remain
open. No gate requested. Next compare the 447-byte DisplayBacktrace
at 0x5ca58d0 against the corresponding ThinLTO build and bind its
two formatting tables. Plain section 1708 has 453 bytes.
