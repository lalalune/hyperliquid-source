# RE-011 #3917: Node #115 Bridge Signature Tracker Pair (`0x368b9d0`, `0x368c5b0`) Emulation & Reconstruction

- **Issue**: Part of `#3917` (`bridge`, `[hard]` Core Functions — Bridge signature tracker pair)
- **Target ELF**: `artifacts/node/115/hl-node` (Linux x86-64; **never executed** — read as ELF bytes and interpreted offline via `tools/x86_115.py`)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Reconstruction**: [`src/bridge/src/sig_trackers_115.rs`](../../../src/bridge/src/sig_trackers_115.rs) (exported from [`src/bridge/src/lib.rs`](../../../src/bridge/src/lib.rs), `#![forbid(unsafe_code)]`, `0` new external crates; cross-checked against [`src/bridge/src/raw_signature_tracker.rs`](../../../src/bridge/src/raw_signature_tracker.rs))
- **Differential Rust tests**: [`src/bridge/tests/bridge_sig_trackers_emulation_115.rs`](../../../src/bridge/tests/bridge_sig_trackers_emulation_115.rs)

## Summary

Full offline x86-64 emulation of both `#115` bridge signature tracker FDEs — **Entry A (`0x368b9d0`, `[0x368b9d0, 0x368c5ab)`, `3,035 B`, `648` insns)** and **Entry B (`0x368c5b0`, `[0x368c5b0, 0x368d379)`, `3,529 B`, `715` insns)** (`6,564 B` combined) — together with `15` native search, clone, and outstanding-vote counter FDEs (`17/17` executed natively) proves both FDEs are monomorphizations of the generic `l1/src/raw_signature_tracker.rs` vote-tracking routine (sharing `Location` `0x6468b38` = `l1/src/raw_signature_tracker.rs:231:9`):

- **Entry A (`0x368b9d0`, called from `0x3f0e920` at `0x3f0e952`, `Bridge2` member `owner + 0x128`)**: Epoch / validator-set finalization signature tracker with key `u64` (epoch), unit value `()`, `0x30`-byte flat outer rows, and `64`-byte output `Option<(Set1, Set2)>` (`NO_DECISION_SENTINEL = 0x8000_0000_0000_0001` at qword 0 when undecided).
- **Entry B (`0x368c5b0`, called from `0x3f0eb10` at `0x3f0eb42`, `Bridge2` member `owner + 0xb8`)**: Withdrawal finalization signature tracker with 32-byte key `BridgeRequestKey` (`+0x00` `u64 word`, `+0x08..+0x1c` `[u8; 20]` address compared first via `memcmp` length `0x14`), 32-byte value `[u8; 32]`, `0x68`-byte flat outer rows, `0x60`-byte flat inner rows, and `96`-byte output `Option<(Set1, Set2, [u8; 32])>`.

## Exact Semantics Proven by Emulation

1. **Voter tag gate (`0x368ba11`, `0x368c5fc`)**: Output qword 0 is initialized to `0x8000_0000_0000_0001` (`NO_DECISION_SENTINEL`). Any input voter tag byte `!= 1` skips the body with no state mutation (while still running the post-loop map-size check).
2. **Active epoch lookup & `0x009b` diagnostic (`0x368ba5d..0x368bc8b`, `0x368c643..0x368c8bb`)**: Reads `active_epoch` at `history + 0x58` and looks it up in `history + 0x00` (`SmallMap<u64, Snapshot>`, B-tree inline or flat `VecDeque` via native `0x4551810` with `0x38`-byte stride). If absent, stores `0x009b` on the stack and calls `0x36dae30` (`MissingEpoch`), leaving tracker state untouched.
3. **Active epoch membership check (`0x368bc88..0x368be27`, `0x368c8b8..0x368ca14`)**: Searches the epoch snapshot's 32-byte validator key map (inline B-tree using GOT `memcmp` `0x64dfb50` length `0x20`, or flat via native `0x4559a60` with `0x68`-byte stride). Non-members return `NotMember` with no mutation.
4. **Decided-value conflict gate (Entry B, `0x368ca65..0x368ca94`)**: After looking up `key` in `tracker + 0x18` (B-tree via native `0x35be450`, flat via native `0x4557cc0`), if the entry is decided (`byte +0x20 == 0`), compares all 32 bytes at `+0x21..+0x41` against `value` using `pcmpeqb` + `pand` + `pmovmskb` + `cmp $0xffff, %eax`. Any differing byte exits as `ConflictsWithDecided` without mutating state. Entry A has unit value `()` so no value conflict can occur.
5. **Known-pair bypass & native outstanding-vote bound (`0x368bf2b..0x368c029`, `0x368cb7b..0x368cc62`)**: If `(key, value)` already exists in the entry's inner map (Entry A: `inner.len > 0`; Entry B: B-tree inline or flat via native `0x455b110`), the outstanding-vote scan is bypassed. Otherwise, native `0x4352850` (Entry A) / `0x4351f60` (Entry B) sums (with `u64::saturating_add`) every undecided `(k, v)` whose `Set1` holds `voter` (skipping `entry.decided`), using native `0x35bd570`, `0x4552770`, `0x37ca060`, `0x37c5300`, `0x37c7030`, and `0x37c8780`. A count `> 0x897` (`2,199`) rejects the vote (`OutstandingLimit`) without mutating state; `<= 0x897` is admitted.
6. **Insert, late vote, and false-to-true quorum latch (`0x368c02f..0x368c3c6`, `0x368cc68..0x368d1a2`)**:
   - Obtains or inserts the outer entry (default `decided = 1` / `None`) and inner `(Set1, Set2)` pair.
   - Already decided (`byte +0x20 == 0`): inserts `voter` into `Set1` (`0x3cdf6b0`) and returns `LateVote` (no new decision).
   - Undecided: calls shared quorum wrapper `0x36872c0` (`before`), inserts `voter` (`0x3cdf6b0`); if `before` was true, returns `AlreadyQuorate` without latching. Otherwise calls `0x36872c0` (`after`); if false returns `Pending`. On `false -> true`, writes `decided = 0` (and 32-byte value in Entry B), clones `Set1` (flat `0x4586260` or B-tree `0x391e790`) and `Set2` (flat native `0x458ac40` trapping `ud2` if non-empty, or empty B-tree), and copies the 64-byte (A) or 96-byte (B) decision into `[out]`.
7. **Post-loop key-sample & dealloc (`0x368c3cb..0x368c4fb`, `0x368d1a7..0x368d2b1`)**: Reads `len = [tracker + 0x30]`. Skips collection iff `(len as i64) >= 0 && len.wrapping_mul(2) < 0x899` (i.e. `len <= 0x44c` = `1,100`). For `len >= 0x44d` (`1,101`) or `len >= 2^63`, builds an iterator over `tracker + 0x18` (flat contiguous, flat wrapped, or B-tree) with `take_limit = 0xa` (`10`), calls `0x3dc7f10` (A) / `0x3dbacc0` (B), and when returned `cap != 0` frees `cap << 3` bytes via GOT `0x64df4a0` (`sdallocx` -> `0x635de30`).

## Verified `.eh_frame` FDEs (`tools/x86_115.py` + GNU `readelf -wf`)

All `38` FDEs below match identically between `tools/x86_115.py` and GNU `readelf -wf`:

| FDE Start | FDE End (half-open) | Size (B) | Executed Natively | Role |
| --- | --- | ---: | :---: | --- |
| `0x368b9d0` | `0x368c5ab` | 3,035 | Yes (`560/560` reachable insns) | Entry A: Epoch signature tracker (`u64 -> ()`, `owner + 0x128`) |
| `0x368c5b0` | `0x368d379` | 3,529 | Yes (`649/649` reachable insns) | Entry B: Withdrawal signature tracker (`BridgeRequestKey -> [u8; 32]`, `owner + 0xb8`) |
| `0x4551810` | `0x455192b` | 283 | Yes | Flat `VecDeque` binary search (`u64` epoch in staking history) |
| `0x4559a60` | `0x4559c27` | 455 | Yes | Flat `VecDeque` binary search (`[u8; 32]` voter key in snapshot) |
| `0x45596d0` | `0x4559807` | 311 | Yes | Flat `VecDeque` binary search (`u64` key in Entry A outer map) |
| `0x4557cc0` | `0x4557fa3` | 739 | Yes | Flat `VecDeque` binary search (`BridgeRequestKey` in Entry B outer map) |
| `0x35be450` | `0x35be560` | 272 | Yes | B-tree search (`BridgeRequestKey` in Entry B outer map) |
| `0x455b110` | `0x455b30d` | 509 | Yes | Flat `VecDeque` binary search (`[u8; 32]` voted value in Entry B inner map) |
| `0x458ac40` | `0x458ac63` | 35 | Yes (+ `ud2` check) | Flat `NoVoter` empty-map clone (`ud2` if `len != 0`) |
| `0x4352850` | `0x4352bc9` | 889 | Yes | Entry A outstanding-vote counter (`saturating_add`, skips decided) |
| `0x4351f60` | `0x43523ce` | 1,134 | Yes | Entry B outstanding-vote counter (`saturating_add`, skips decided) |
| `0x35bd570` | `0x35bd653` | 227 | Yes | B-tree search (`[u8; 32]` voter key in `Set1`) |
| `0x4552770` | `0x455293b` | 459 | Yes | Flat `VecDeque` binary search (`[u8; 32]` voter key in `Set1`) |
| `0x37ca060` | `0x37ca274` | 532 | Yes | B-tree `Iter::next` for Entry A outer map |
| `0x37c5300` | `0x37c5529` | 553 | Yes | B-tree `Iter::next` for Entry B outer map |
| `0x37c7030` | `0x37c7251` | 545 | Yes | B-tree `Iter::next` for Entry A inner map |
| `0x37c8780` | `0x37c89aa` | 554 | Yes | B-tree `Iter::next` for Entry B inner map |
| `0x36cd770` | `0x36cd80b` | 155 | Yes (unwind check) | `drop_in_place::<SmallMap<[u8; 32], ()>>` |
| `0x36872c0` | `0x36874d1` | 529 | Boundary hook | Shared quorum wrapper (`0x36c7f70` + `NoVoter` `ud2` guard) |
| `0x36dae30` | `0x36db17a` | 842 | Boundary hook | Missing-epoch `0x009b` diagnostic sink |
| `0x3ccef30`, `0x3f14910`, `0x3ccf380`, `0x3f17f20` | exact FDEs | 2,333 | Boundary hooks | Entry A outer/inner `SmallMap::entry` & `or_default` |
| `0x3cd0480`, `0x3f161e0`, `0x3cd29b0`, `0x3f17320` | exact FDEs | 3,137 | Boundary hooks | Entry B outer/inner `SmallMap::entry` & `or_default` |
| `0x3cdf6b0`, `0x391e790`, `0x4586260`, `0x391ca70` | exact FDEs | 3,529 | Boundary hooks | `Set1::insert` & voter-set clone helpers |
| `0x3dc7f10`, `0x3dbacc0`, `0x36d18e0`, `0x36d3a40` | exact FDEs | 2,328 | Boundary hooks | Post-loop `take(10).collect()` & decision drop helpers |
| `0x3f0e920`, `0x3f0eb10` | exact FDEs | 1,106 | Static anchors | Caller wrappers (`0x3f0e952 -> 0x368b9d0`, `0x3f0eb42 -> 0x368c5b0`) |

## Instruction Coverage Breakdown

- **Entry A (`0x368b9d0`, `648` total instructions)**:
  - **`560 / 560` (`100.0%`)** reachable normal-path instructions executed across `22` Entry A vectors.
  - `13` alignment padding instructions (`nop` / `66 90`).
  - `25` cold panic/unwind tail instructions (`>= 0x368c544`, with both B-tree null-root panic sites to `0x646f278` and unwind drop `0x36cd770` independently verified).
  - `50` provably-unreachable invariant-guarded instructions (`17 + 8 + 3 + 7 + 12 + 3 = 50`):
    - `17` insns (`0x368beaa..0x368becf` = `9`, `0x368c078..0x368c09d` = `8`): flat `VecDeque` binary search for `SmallMap<(), V>` with `len >= 2` (impossible for unit key `()`).
    - `8` insns (`0x368befa..0x368bf26`): B-tree descent on non-null root with `len == 0` (violates `BTreeMap` invariant).
    - `3` insns (`0x368c1c1..0x368c1d9`): empty-tree `Set1` clone immediately after `Set1::insert` (`len >= 1`).
    - `7` insns (`0x368c21c..0x368c237`): non-empty tree `Set2` clone (uninhabited `NoVoter`).
    - `12` insns (`0x368c380..0x368c3be`): drop previous decision on a second loop iteration (`0xf(%rsp)` is hardcoded `0` at `0x368ba53`).
    - `3` insns (`0x368c451..0x368c455`): post-loop flat `len == 0` branch already skipped at `0x368c3ea`.
- **Entry B (`0x368c5b0`, `715` total instructions)**:
  - **`649 / 649` (`100.0%`)** reachable normal-path instructions executed across `25` Entry B vectors.
  - `12` alignment padding instructions (`nop` / `66 90`).
  - `25` cold panic/unwind tail instructions (`>= 0x368d312`, with both B-tree null-root panic sites to `0x646f278` independently verified).
  - `29` provably-unreachable invariant-guarded instructions:
    - `3` insns (`0x368cf11..0x368cf29`): empty-tree `Set1` clone immediately after `Set1::insert` (`len >= 1`).
    - `7` insns (`0x368cf6c..0x368cf87`): non-empty tree `Set2` clone (uninhabited `NoVoter`).
    - `16` insns (`0x368d140..0x368d19a`): drop previous decision on a second loop iteration (`0x7(%rsp)` is hardcoded `0` at `0x368c639`).
    - `3` insns (`0x368d21e..0x368d222`): post-loop flat `len == 0` branch already skipped at `0x368d1c1`.

## Verification Metrics

- **Vectors**: `47` (`22` Entry A + `25` Entry B), `1,494,338` total interpreted instructions, `17/17` native FDEs executed, `vectors.jsonl` SHA-256 `ed0518959a7bdcaf9d121d5c1eda662de4ff78c7ee03afa71c64a975eccffeec`
- **Caller-buffer poison independence**: `47/47` vectors verified identical under `0xA5`, `0x00`, and `0xCC` caller-buffer & stack fills
- **Panic & unwind paths**: B-tree null-root panic (`0x646f278` = `library/alloc/src/collections/btree/map.rs:306:46`) verified on both `Set1` and `Set2` sites across Entry A & Entry B; native flat `NoVoter` `ud2` (`0x458ac61`) verified; native unwind drop `0x36cd770` verified freeing exact `cap << 5` bytes via `sdallocx`
- **ELF mutants**: `18/18` KILLED purely semantically (`fault_kills=0`, `objdump_verified=18/18`)
- **Isolated Rust mutants**: `12/12` KILLED (`rc == 101` and `"test result: FAILED."`)
- **`-O` guard**: `python3 -O verify.py --check` exits non-zero

## Reproduce

```sh
export PATH="/opt/homebrew/opt/binutils/bin:$PATH"
p=research/work-items/RE-011-i3917-bridge-sig-trackers-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
! python3 -O "$p/verify.py" --check >/dev/null 2>&1
rustfmt --check src/bridge/src/sig_trackers_115.rs src/bridge/tests/bridge_sig_trackers_emulation_115.rs
cargo test --manifest-path src/bridge/Cargo.toml --offline --locked
cargo test --manifest-path src/bridge/Cargo.toml --release --offline --locked
cargo clippy --manifest-path src/bridge/Cargo.toml --offline --locked --no-deps --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --manifest-path src/bridge/Cargo.toml --offline --locked --no-deps
CARGO_TARGET_DIR=/tmp/hl-node-check-target cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```
