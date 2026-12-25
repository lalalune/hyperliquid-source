# RE-007 #3920 · dex-registry · slot 6 through the mode-4 refresh

Linux x86-64 node #115 • `artifacts/node/115/hl-node` • SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

Assignment base `f5117dd4f7fa083c6ca9362004dd9943f68da354`. The shared checkout
had advanced to `ae37aeb883fc2edc9737440b36bb9758bf886eec` at first inspection
and moved during testing. Git diff against the assignment base showed no changes
to the selected workspace or collector packet. The private workspace compared
equal to the shared copy. Evidence only for the DEX metadata and clearinghouse
registry task. No added coverage or gate change.

## Finding

The tag-one snapshot reaches the first update with a **zero** tag. For the
observed selector and mode, the first update increments two counters and takes
its short return even for a nonzero key. The refresh then checks membership
again. This connects the collector callers listed in
[the collector packet](../RE-007-i3926-dex-registry-l1map-option-keys/README.md)
to [the refresh packet](../RE-007-i3920-pdi-refresh/README.md) and resolves
the branch inside three separate first-update FDEs.

| Dispatcher | Slot 6 destination | Collector | Refresh | First update | Short return |
|---|---|---|---|---|---|
| 0x2c37ee0 | 0x2c38125 | 0x22b2750 | 0x2a88380 | 0x2a83ef0 | 0x2a8451b |
| 0x5589950 | 0x5589b93 | 0x5acab10 | 0x55883a0 | 0x55806e0 | 0x5580a23 |
| 0x558a600 | 0x558a843 | 0x5acab10 | 0x5588670 | 0x5580d10 | 0x558136b |

### Observed in the ELF

1. RCX indexes signed 32-bit table-relative offsets. Slot 6 reads state
   +0x6c8. Negation overflow selects the tree representation. The other
   path forms two slice ranges with three 184-byte multiplies. Both join
   at the iterator stores. RDI receives the result slot, RSI the iterator.
   The collectors write pairs (1, first row word) at 16-byte spacing.
2. With incoming DL = 4, the unsigned mode gates pass. The nonempty loop
   bounds its cursor by pointer + 16 × length. It loads tag and key, moves
   the key to RDX, and skips the tag-zero indexed load at stride 0x510.
   `49 83 f7 01` flips tag 1 to 0. Refresh receives (RDX, RCX, R8) =
   (key, 0, key). No conclusion about the meaning of other mode numbers.
3. Refresh shifts that triple into RCX, R8, R9 and writes zero at its stack
   top. In the first update the return address, six pushes and 0x178-byte
   frame put this zero at RSP+0x1b0. Before testing equality the code
   increments state+0xab0 (+0x1620 in 0x55806e0) and the helper result's
   +0x38 word. Each INC selects all ones on wrap using CMOVE.
4. The saved R8 equals the stack word. Its zero test skips comparison of
   the second payload at RSP+0x1b8. The short return writes zero at out+8
   and 0x1a2 at out+0. That tag bypasses the refresh error drop. The saved
   key becomes the search argument for the same +0x6c8 field via 0x4556410
   or 0x35bf460 (null tree exits directly).

### Inference and limits

The observed complement and conditional payload comparison support an
optional index on the update side. The collector's Rust `Some(key)` expresses
the observed bits. A two-variant selector remains possible, especially given
the dispatcher's use of the tag-zero payload. Neither exact type nor the
176-byte value identity is established. This trace assumes valid inputs,
normal helper returns and preserved callee-saved registers. It does not
establish the counter names, helper side effects, other modes, dynamic
reachability, full update semantics or linked equivalence. A next step is
to bind the producer of DL and RCX above the dispatcher.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) contains the eleven disjoint
ELF FDE extents and hashes, table words, call bytes, branch bytes and return
stores. The verifier resolves .eh_frame_hdr entries into .eh_frame and
decodes complete bodies with Capstone x86-64 Intel syntax. It checks selected
instructions and branch destinations. The two prior Rust bodies and target
slices are separately SHA-256 checked. Direct byte comparison gives 760 and
762 equal bytes of 789 each. All 56 differences lie within eight four-byte
relocation fields per body from the prior records. No other masks. No
normalization of dispatcher, refresh or first-update instructions.

Test results: macOS arm64, Python 3.12.14, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0. Replay from repository root with the installed toolchain.

```sh
P=research/work-items/RE-007-i3920-late25-option-keys-lead-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Nine controls reject alternate table slots, changed XOR immediates and
reversed zero branches. The replay compiles the actual keys.rs and l1map.rs
with a native probe under work/. It drops each map before checking its
snapshot, covering empty variants, a physically wrapped ring with u64::MAX
and a reverse-inserted tree including zero. The independent prefix model
tests saturation, tag mismatch, equal and unequal payloads, and ignored
payloads. It models the two observed additions and comparison only.
No captured binary runs.

Additional scoped commands (the shared checkout supplied the Python tests)

```sh
D=src/node115-dex-registry-l1map-option-keys
CARGO_TARGET_DIR="$PWD/work/target" cargo +1.95.0 test --offline --locked --workspace -j1 --manifest-path "$D/Cargo.toml"
TMPDIR="$PWD/work" CARGO_TARGET_DIR="$PWD/work/old" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true python3 -B -m unittest -v tests.test_dex_registry_l1map_option_keys_115
```

Cargo passed with zero built-in tests across b, l and doctests. The binary
uses tikv-jemallocator and calls exercise_all. The serde/rmp dependencies
and allocator built offline. A separate locked library build and native
probe linked against its rlib also passed the snapshot cases.

The prior Python suite passed committed-body comparison and shard consistency.
The third test, test_rebuild_is_identical, failed with
`no post-ThinLTO codegen-unit objects`. The prior verifier filters its native
build for ELF objects. This host targets aarch64-apple-darwin. Rebuilding
the original x86-64 Linux ThinLTO objects remains unverified here.
