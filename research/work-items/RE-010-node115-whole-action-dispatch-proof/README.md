# RE-010 #3924 — index 75 through both dispatch paths on #115

Linux x86-64 action-dispatch, base b7afab26968638c5f50e58fd5f8796fe725a398a.
The sole input ELF is artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are unrebased virtual addresses, ends exclusive.

## Finding

All three “open” index 75 rows in ../RE-010-node115-action-entry-inventory/entries.tsv
have a two-call path. The last conditional jump before the wrapper calls the
guard can skip it. Inside the guard the zero flag returns error 0x92 without a
downstream call. The enabled path passes state, key and action to the same
entry as the corresponding inner router. The inner arm independently checks
the same flag, writes 0x92 on the disabled branch and compares the enabled
result with 0x1a2. The guard maps that success word to byte 14, otherwise
returning byte 15 with the 112-byte error area at +16.

| Copy | Outer wrapper call | Guard | State byte | Inner call | Common destination |
|---|---|---|---|---|---|
| Central | 0x2c046b1 | 0x2399250 | +0x42ad | 0x2bdbdc8 | 0x2c33880 |
| Timed | 0x54fb6a3 | 0x58c17e0 | +0x42ad | 0x55f9cc4 | 0x5577ed0 |
| Recording | 0x553b713 | 0x58c1870 | +0x4e1d | 0x55fad94 | 0x55774c0 |

These edges and offsets are observations. The name SendToEvmWithData and
the interpretation of the flag follow src/action-dispatch/src/dispatch.rs
and the fallible-handlers packet. The 20-byte key and niche carriers use
that packet's ABI model. The action reference stands for an opaque pointer.
No original Rust type or downstream implementation is claimed.

## Candidate for coordinator

0x58c17e0..0x58c1861 is absent from the mapped inventory and both window
sources on this base. Its raw FDE is at 0xfb37e8. The upper-twins rule H
audit lists this start among retired starts. The central destination would
be wrong here. guard.rs independently builds the guard, with a private
opaque call boundary, using rustc 1.95.0 twice per copy. The initial
public helper and Result::map trial yielded 138 bytes and failed extent.
The private helper and early error propagation yield a 129-byte FUNC.

Use rebuilt.hex at decoded offset 0 and records.json key relocations.
Only bytes [30,34) are relocated, R_X86_64_PLT32 with addend -4. The timed
object has 125/129 raw equal and 125/125 outside that field. The verifier
gets S from the enabled path of inner table 0x927b08 slot 75, then computes
S + A - P before comparing the entire guard. All 129 bytes agree without
a mask after placement. Central and recording are existing comparisons.
The only external dependency of the timed guard is the direct call. There
is no static data reference or vtable in the guard. The compiler stub is
excluded. Redirecting the timed call to the recording entry or reversing
the zero branch in memory fails comparison even after digest validation.

## Scope and limits

The six routers are roots from the switch and action-entry packets.
verify.py checks each signed table consumer and all 552 landing sites.
It follows both conditional successors to first calls, resolving RIP slots
through ELF RELATIVE relocations. It checks 276 wrapper and 273 inner
bindings against entries.tsv, excluding the three local index-zero cases.
For the 16 supplied leads it also checks 18 wrapper-to-handler edges
(including shared 62/91). These are static possible paths, without unwind
edges or path feasibility analysis. Every counted extent is checked against
the encoded PC-relative FDE start and range via work/index/node-115-fde.tsv.

On this revision the distinct routers, entries and three guards give a
bounded set of 546 FDEs / 720,553 bytes. Exact interval and target hash
joins find 415 / 462,642 bytes, including 13 / 11,921 bytes credited to
action-wire, dex-registry, exchange or staking. The 131 missing / 257,911
bytes include this candidate and all 16 leads / 12,953 bytes. Separately
the mapped packet has 586 of 722 exact joins. Its union with this bounded
set adds the timed guard alone. These joins do not replay other rebuilds.
The catalogue and live shard results in offline.log are base snapshots
and can change as windows land.

Identity stays open. Neither set establishes the module denominator.
The three index 75 downstream bodies (7,993 bytes) remain unmatched,
including their indirect calls, cleanup, data and transitive ownership.
The next question is which downstream calls are shared with EVM and
which belong to dispatch. No registration or progress change requested
from this verifier.

## Evidence

Change types: non-ui

Test results: Run from repository root with the existing FDE index, Python
3, Capstone 5.0.7, pyelftools 0.32 and rustc +1.95.0. The verifier runs
rustc --edition=2021 -O --crate-type=lib --emit=obj with --cfg recording
only for the recording layout. Temporary object files go under work/.
No Cargo dependencies, captured execution or network access.

Proof of change: Rebuild and verify the timed candidate and both controls.

Runtime logs: offline.log records the offline comparison and exact command.

```sh
p=research/work-items/RE-010-node115-whole-action-dispatch-proof
python3 -O "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/verify_packets.py "$p"
```
