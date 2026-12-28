# Node #115 L1 collateral move wrapper at 0x55817e0

This RE-011 packet reconstructs one complete x86-64 exchange function. The
compiled Rust function matches **1,166/1,166 non-relocation bytes** with
`diffs=[]`. Applying all 15 verified relocations gives **1,226/1,226 bytes**.
Verification reads the node as data. There are no catalogue or milestone edits.

| Property | Observation |
|---|---|
| Node #115 SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Half-open range | `[0x55817e0, 0x5581caa)`, file offset `0x55807e0`, 1,226 B |
| Target body SHA-256 | `30719705ca79c9df833ed285d0bcf80f7ba0ec00945fb8fe19bb88ae9bdce553` |
| Object body SHA-256 | `119f56892ff4e24d9935039ca9f572e9bc360f6577cd37a7e9aa977ff7dee805` |
| Unwind | FDE 107112 at `0xf85afc`, CIE `0xca6ed8` at section offset zero, no LSDA |
| CFA | 34 operations plus two padding NOPs, identical 59-byte FDE program |
| Direct E8 sites | `0x5583117`, `0x55845da`, `0x5588e6f`, `0x558942a` |

## Behavior and scope

The tag at `[r9]` selects the work before transfer. For tag 2 a primary
lookup hit triggers mode 3. The predicate on state +0x670 then controls a
second request in mode 0. The lookup at state +0x6c8 uses a high-bit sentinel
to select tree search. An empty tree skips dispatch. Both lookup forms
treat a zero result tag as a hit.

Tag 1 supplies another key and a limit. A hit triggers a limited mode 3
request. Failure branches to `0x5581c2a`, releases the error and returns
**without transfer**. Otherwise the primary lookup can trigger mode 3 before
transfer. A primary error is released and transfer still runs. The success
tag is `0x1a2` and the copied error spans 112 bytes.

The Rust model and packet structure adapt [#54068](https://github.com/lalalune/hyperliquid-source/pull/54068).
That adjacent function starts six bytes beyond this extent. All non-relocation
bytes agree. Four dispatch calls here resolve to `0x5609fb0` and the transfer
resolves to `0x5580d10`. These five calls distinguish the two wrappers.
Earlier static analysis in [#6210](https://github.com/lalalune/hyperliquid-source/pull/6210),
[#6212](https://github.com/lalalune/hyperliquid-source/pull/6212) and
[#6213](https://github.com/lalalune/hyperliquid-source/pull/6213) describes
the caller flag, mode selection and early exit.

| Helper role | Operand offsets in the function | Destination |
|---|---|---|
| Tree lookup | `0xa0`, `0xea`, `0x325` | `0x35bf460` |
| Ring lookup | `0x10a`, `0x27b`, `0x345` | `0x4556410` |
| Dispatch | `0x167`, `0x258`, `0x2e1`, `0x39e` | `0x5609fb0` |
| Error release | `0x1de`, `0x415`, `0x4b4` | `0x5630000` |
| Side predicate | `0x20f` | GOT `0x64e7180` resolves to `0x369b360` |
| Transfer | `0x43d` | `0x5580d10` |

## Replay

Run from this directory on x86-64 Linux with Rust 1.95.0, Python 3.10+
and GNU readelf. Set `HL_NODE_115_BIN` to the pinned ELF for live checks.

```sh
export CARGO_BUILD_JOBS=1
sha256sum -c MANIFEST.sha256
(cd harness && nice -n 10 cargo test --offline --locked -j 1)
python3 -B verify.py --offline --check --rebuild --controls
python3 -B verify.py --live --check --rebuild --controls
```

Both local crates forbid unsafe code. Release uses optimization level 3,
overflow checks, one codegen unit, zero external crates and no LLVM arguments.
The verifier retains temporary objects and skips executable linking. It
checks one complete STT_FUNC and binds its FDE through the object relocation.
The CIE uses `zR` augmentation. The encoded CFA digest includes padding.

The unrelocated object in `body.hex` matches 1,174 raw bytes. The 52 raw
differences lie in 60 operand bytes. Each of the 14 PLT32 fields and one
GOTPCREL field is four bytes wide with addend −4. The verifier computes
each displacement from the destination and field VA, applies it to a copy
and checks the complete result against the target. Offline replay uses
the saved displacements in `evidence.json` and the pinned target digest.
Only live mode checks the image, target FDE, dynamic relocation, helper
starts and direct caller census. Set `HL_MOVE_OFFLINE=1` for offline Python tests.

Each mode rejects 2,577 controls. These cover one mutation at each byte of
both bodies, two truncations, a missing relocation, 75 relocation field
changes, a missing GOT entry, six missing callee starts, 34 CFA deletions,
an LSDA change and five substitutions of the adjacent wrapper's callees.

Names and layouts are inferred. The harness models opaque callees with
one-key fixtures and records call sequences in tests. A cold hint, compiler
fence between payload reads and black box on the copied account constrain
code generation. No synchronization behavior, helper-body equivalence,
complete indirect caller inventory or whole-node equivalence is claimed.
