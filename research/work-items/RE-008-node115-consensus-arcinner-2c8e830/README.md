# RE-008 · consensus `ArcInner` cleanup at `0x2c8e830`

Target: Linux x86-64 node **#115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue lane: **#3926, consensus**. All work is static and offline; neither the node nor a probe was run.

## Result

**Bounded negative result. No exact candidate, no byte-window registration, and no completion credit.**

The selected, previously unregistered extent is
`0x2c8e830..0x2c8e8f7` (**199 bytes**). Three complete same-size candidates were linked to the independently observed target endpoints and compared without masks. Their complete difference sets are retained in `comparison.json`; none is registered in `fp-consensus.json` or any other coverage shard.

The original payload type, source-level drop implementation, generic crate ownership, and whole-component identity remain unknown. Nested `Option` and `Frame` are layout probes, not recovered source names.

## Target observations

`target.py` re-derives every observation below from the authenticated ELF. `target.json`, `target.bin`, and `target-disassembly.txt` retain the raw records.

* FDE: `0x2c8e830..0x2c8e8f7`, 199 bytes; FDE VA/file offset `0x1190ebc`, CIE `0x103d604`. The complete CIE/FDE bytes include the prologue/epilogue CFA changes and saved `rbx`, `r12`–`r15` rules. An FDE extent alone is not treated as proof of a source function boundary.
* Direct calls: `+0x39 → 0x2cceea0` (`Rx::pop` stand-in endpoint), `+0x48 → 0x2c99f50` (payload cleanup), and `+0xbc → 0x63f0a50` (`_Unwind_Resume`). RIP-relative slots are `0x64df4a0 → 0x635de30` (`_rjem_sdallocx`) and `0x64df4c0 → 0x1680cab` (`panic_in_cleanup`).
* The drain loop compares the returned niche word against `0x8000000000000008` at `+0x26` and exits with `jae` at `+0x43`. The deallocation size is `0x2f20`; the block-link walk and vtable cleanup are retained in the disassembly.
* LSDA: `0x271e0c..0x271e2c`, 32 bytes. Call-site entries are `(start=48, length=29, pad=160, cleanup)`, `(77, 105, no pad)`, `(182, 3, pad=193, action 1/filter -1)`, and `(185, 14, no pad)`. Thus the normal cleanup call has an unwind path through `+0xa0` to `_Unwind_Resume`, while a panic during the destructor cleanup reaches `panic_in_cleanup` at `+0xc1`.
* The only direct call to the selected FDE is `0x2ceee7f`, inside `0x2ceec90..0x2ceee92`. That caller has no direct consensus `Location` reference and no `R_X86_64_RELATIVE` slot points directly to the selected FDE.
* Two bounded parent edges establish consensus relevance: `0x2af2d6e` in `0x2af0660..0x2af45e1` and `0x2cbe3fe` in `0x2cbbbe0..0x2cbfc3f` both call `0x2ceec90`. Those parent FDEs reference `node/src/consensus/server.rs` lines 46, 50, 83, 90, 207, and 217. Exact instruction references, `Location` slots, lines, and columns are in `target.json`. These references do **not** prove the selected generic's original payload type.

## Candidate comparisons

All candidates use rustc 1.95.0, ThinLTO, `opt-level=3`, `codegen-units=16`, overflow checks, Tokio 1.53.1 with only its `sync` feature, and the retained jemallocator artifact. `Buffer<44>` is only a 47-word layout stand-in; `Frame` has an out-of-line `Drop` implementation and a `ManuallyDrop` field.

| candidate | type boundary | raw SHA-256 | linked differences |
|---|---|---|---|
| `eight` | `Frame<Option^8<Buffer<44>>>` | `cb115b86a9efc0c885bfd43e102acade1db4aee13ec7b0d9d527351cb51ceafe` | `[40, 67]` |
| `nine` | `Frame<Option^9<Buffer<44>>>` | `148fc1918f83b47b9cb4d4fce34938473dca0c9bb9721120f33137d3c6a5646e` | `[67]` |
| `boundary` | `Option<Frame<Option^8<Buffer<44>>>>` | `a176b72b038d7caf497e6128484a86e80ed5ca252edb88e3808e98c91b93c4cf` | 53 bytes; full list in `comparison.json` |

The eight-`Option` control was rebuilt with the reduced sync-only dependency set and reproduced the archived two-byte result exactly. Its immediate/branch is `0x8000000000000007` followed by `ja`; the target uses immediate 8 followed by `jae`. Those two unsigned exit conditions are arithmetically equivalent at this instruction, but the produced code is not byte-exact and this observation does not establish source or whole-type equivalence.

Adding a ninth nested `Option` changes the immediate to 8 but retains `ja`, leaving offset 67 different. It also changes the niche boundary represented by the source-level probe, so a one-byte patch would not turn it into established target semantics. Moving `Frame` inside the outer `Option` changes the CFG and stack layout, shifts the payload/free relocation positions from target `+73/+89` to `+75/+91`, and produces 53 mismatches. The bounded niche-boundary search therefore stops without registration.

`comparison-disassembly.txt` retains complete target and linked-candidate disassemblies. The eight- and nine-`Option` differences are outside every relocation operand; the boundary candidate's shifted relocation positions are explicitly identified in `comparison.json`. The report also records wrong-endpoint, shortened/extended-length, and 199 single-byte comparator controls. Artificial in-memory patches used solely to test the comparator are not emitted as candidates and are not reconstruction evidence.

## Offline replay

From the repository root, with Python 3.14, Capstone 5.0.7, pyelftools 0.33, and the authenticated artifact:

```sh
p=research/work-items/RE-008-node115-consensus-arcinner-2c8e830
python3 -B "$p/target.py"
python3 -B "$p/rebuild.py"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_node115_consensus_arcinner_2c8e830.py
```

To regenerate the retained candidate sections without network access, use the committed sources and manifests. The following are the exact build forms used on the isolated Boat Linux worktree; the allocator path is the retained artifact from the earlier static probe, not a downloaded substitute:

```sh
p=research/work-items/RE-008-node115-consensus-arcinner-2c8e830
CARGO_HOME="$PWD/work/nine/cargo" \
CARGO_TARGET_DIR="$PWD/work/nine/tokio-sync" \
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
cargo +1.95.0 build --release --locked --offline -j1 \
  --manifest-path "$p/sync-manifest/Cargo.toml"

for n in eight nine boundary; do
  rm -rf "work/nine/out-$n"
  bash "$p/build.sh" \
    "$PWD/work/nine/tokio-sync/release/deps" \
    "/home/user/hl115-kimi-3906/work/re001-periodic-monitor-target/release/deps" \
    "$p/probe-$n.rs" "$PWD/work/nine/out-$n"
done
python3 -B "$p/target.py" --write
python3 -B "$p/rebuild.py" --write \
  --eight work/nine/out-eight \
  --nine work/nine/out-nine \
  --boundary work/nine/out-boundary
python3 -B "$p/verify.py"
```

The original dependency-only manifest was built at `work/nine/sync-manifest/Cargo.toml` with the same locked contents. A fresh full-feature Tokio build was **not** used: locked `signal-hook-registry` 1.4.9 and `parking_lot` were absent offline. Cached `signal-hook-registry` 1.4.5 was explicitly rejected as a substitute. The checked-in sync-only lock contains only Tokio 1.53.1 and `pin-project-lite`.

## Validation boundary

The focused replay checks target identity, complete CFG decoding, all five candidate relocations, raw/linked body hashes, CFI/LSDA, two consensus caller paths, exact mismatch sets, corruption controls, and the absence of coverage for these three candidates. A separate registration must match the complete target under the five recorded operands. See the later [channel drain comparison](../RE-008-i3926-channel-exit-branches/). Repository `make verify` and `make catalogue-check` are separate final checks. No hosted CI, node execution, full-node build, or binary equivalence is claimed.
