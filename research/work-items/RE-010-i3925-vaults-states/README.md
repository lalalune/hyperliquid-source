# RE-010 #3925 Vault user_states Vec writers

Vaults, Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0950eb3690 plus RE-010-i3925-vaults-vec-time. Static ELF VAs only.
No captured or rebuilt executable run. New work MIT.

## Evidence

Can the three field writers be linked byte for byte without reading their
own call operands for placement? **Yes, 1245/1245 bytes across three FDEs
after placement**, one compiled body. No gate change. Parallel work
6dd5001053 landed during analysis. Its standalone model also matches the
unplaced hash. This experiment uses actual serde and rmp-serde, derives
all nine PLT32 placements from disjoint code and registers the linked
windows once. No additional credit for the other model or the already
registered 289-byte borrowed writer family.

| Parent call | Field FDE, end exclusive | collect_seq | Pair writer | State writer | Reserve |
|---|---|---|---|---|---|
| 0x28b9ba8 | 0x2940610..0x29407af | 0x220e980 | 0x2287b80 | 0x28baab0 | 0x231e050 |
| 0x44a6c40 | 0x44fad20..0x44faebf | 0x4168af0 | 0x41bd090 | 0x44a7740 | 0x43bd910 |
| 0x4d7e7f0 | 0x4e0c820..0x4e0c9bf | 0x52a3070 | 0x5316e80 | 0x4d7f960 | 0x5963a10 |

The prior HashMap harness emitted 205 bytes. map.patch adapts the MIT
iterator from RE-008-node115-consensus-identity-batch-31/harness/base_l1map/src/lib.rs.
A VecDeque of (H160, 48-byte value) or BTreeMap with a common iterator
passed to collect_seq yields 415 bytes. This agrees with the overflow
branch after negating the first qword at 0x2940671 and the two-slice
address calculations at 0x29406d9..0x29406f1 (9 times 8 bytes per pair).
The key uses immediate stores at 0x2940656 and 0x294065a. Names, inner
value semantics and exact upstream types remain inferences.

## Placement and controls

The predictor uses the unique call to a 415-byte FDE in each parent
and its seven calls to the same reserve routine. It scans Wave 20
registered 831-byte collect_seq bodies for the 72-byte stride and
24-byte value offset. Six qualify. Each calls one pair writer twice.
Only three pair writers call a function with byte stores for o, f and b,
the nested record keys from RE-001-i3925-vaults-rmp-serializers-wave1.
Those three functions each call one routine eleven times, also called
by the pair writer. Matching that routine to the parent's reserve selects
exactly one collector per parent. The rejected candidates are in offline.log.
This is a layout inference for this digest. The destinations had been
observed during analysis, so this is a reproducible independent derivation,
not a blind test.

object.bin preserves the unlinked Rust function. Before placement the
raw counts are 403, 403 and 406. The 403 bytes outside three four-byte
PLT32 operands match in every copy. At offsets 0x11e, 0x14c and 0x185
the verifier writes S + A - P using compiler addend -4, then checks all
bytes with zero masks. Each placed result in bodies.bin occurs exactly
once in .text. All 403 low-bit mutations, three shifted masks, truncation
and both wrong-region substitutions per copy fail. records.json preserves
all offsets, hashes, unplaced and placed comparisons. No data or vtable
relocations or indirect calls in these bodies. FDE extents verified,
unwind byte identity and transitive callee closure open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2), opt-level 3, overflow checks,
ThinLTO. From repository root with locked dependencies cached and fresh
work directories. Both independent builds must agree on bytes and slots.

```sh
p=research/work-items/RE-010-i3925-vaults-vec-time
d=research/work-items/RE-010-i3925-vaults-states
for i in 1 2; do
  mkdir -p work/vmap$i
  cp -r research/work-items/RE-001-i3925-vaults-vault-rmp-serialize/harness work/vmap$i/
  (cd work/vmap$i/harness && git apply "../../../$p/time.patch" && git apply "../../../$d/map.patch")
  CARGO_TARGET_DIR=$PWD/work/vmap$i/out RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --offline -j4 --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path work/vmap$i/harness/Cargo.toml
done
python3 "$d/compare.py" work/vmap1/out work/vmap2/out
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add `--write` to regenerate binary and JSON outputs or `--register` to
invoke the vaults shard writer followed by a separate `make catalogue`.
Next compare the three downstream state writers. An exploratory derived
o/n/v/l model produced 1149 bytes against 1087/1095, so the inner value
in this experiment remains a size witness only.
