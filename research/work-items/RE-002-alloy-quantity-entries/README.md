# RE-002 · Serde JSON quantity entries at 0x258ff40 and 0x25b4b40

#11387 and #3929, foundation, vendored-crates. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Reference 8b06986451.

## Evidence

The [earlier reward probe](../RE-002-node115-reward-serialize-entry/)
tested direct and doubly referenced nested vectors. Its negative results
stand. The retained wave-3 body has MOV rdi,rbx at +114. Both targets
have MOV rdi,[rbx] at the same point, after the colon write. A
[derived field wrapper](main.rs) using Serde's with attribute and
flatten reproduces that late load for two different quantity adapters.

| Complete FDE and object function | Raw | Outside relocations | Tail field +130 |
|---|---:|---:|---|
| [0x258ff40,0x258fff1) | 139/177 | 137/137 | 0x2967920, quantity::opt |
| [0x25b4b40,0x25b4bf1) | 140/177 | 137/137 | 0x2666ed0, quantity::u128_vec_vec_opt |

At 0x299df87 and 0x299dfae the first entry receives blockNumber and
transactionIndex. These two field wrappers yield identical bodies and
the same tail. The replay retains both symbols and registers one interval.
The jump at 0x2338954 supplies reward to the second entry. Its distinct
tail calls 0x23523d0 and 0x2586680. This agrees with the nested rows
observed in the [fee history path](../RE-011-node115-fee-history-request-admission/reward-json-3922/).
The two unlinked entry byte streams are identical. The outgoing relocation
symbols, destinations and caller literals distinguish the placements.

Both entries have ten four-byte relocation fields. The replay checks
comma and colon at 0x5f1454 and 0x5f1455, panic text at 0x5f2167 and
the ser.rs Location at 0x6433b98 (641,42 with different path prefixes).
It resolves both write_all edges to 0x22f2f70, format_escaped_str to
0x25bf160 and the relative error and panic slots to 0x5c54780 and
0x1680e60. CFI agrees modulo trailing zero nops. Neither entry has an
LSDA or a vtable dispatch. No complete CIE or linked-image claim.

## Rebuild and controls

Rust 1.95.0, Linux x86-64, release ThinLTO, opt-level 3, overflow checks,
16 codegen units. The [build](build.sh) uses the existing MIT writer
as a separate library in the same probe package. The consumer keeps both
derived serializers live. The [primary lock](actual.lock) and [controls](Cargo.lock) include
alloy-serde 2.0.4, alloy-primitives 1.6.1, serde 1.0.228 and the local
serde_json 1.0.152 with raw_value and unbounded_depth. Compile only.

```sh
p=research/work-items/RE-002-alloy-quantity-entries
bash "$p/build.sh" f
bash "$p/build.sh" g
python3 -B "$p/replay.py" f g >work/quantity-115/replay
diff -u "$p/offline.log" work/quantity-115/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
```

[Output](offline.log) lists variant, VA, object size, FDE size, raw and
fixed matches, then qualification. Different extents give no aligned
counts. Use replay.py f g --write to regenerate [records](records.json)
and [bodies](bodies.bin), then register.py --apply to replace both HSE3
entries. Replays compare independent builds, reject either one-byte
boundary shift, removal of any individual relocation and one bit change
in each fixed byte. Comparing the original HSE3 object leaves precisely
offsets 115 and 116 unequal and 135/137 fixed bytes matching.

The primary actual build uses tikv-jemallocator 0.6.0 as the global
allocator and consumer LLVM inline threshold 225. Full uses the same
threshold and the default allocator. The jem build
adds the repository's jemalloc ABI shim. Low keeps that allocator and
uses threshold 100. Plain restores 225 and removes raw_value from jem,
shortening both entries to 142. The other four variants qualify both
entries. The threshold is a comparison setting. These results constrain
features and reference handling without selecting an exact release.

## Reward adapter at 0x2666ed0

With the primary allocator, the complete FDE [0x2666ed0,0x2666fdb)
matches 232/267 raw and 231/231 outside nine relocation fields. Both
_rjem_sdallocx references at +124 and +203 resolve to slot 0x64df4a0
and relative target 0x635de30. The inner loop keeps the callee in r13.
The shim gives direct calls and a different register allocation. The
primary CFI agrees modulo trailing zero nops and the LSDA bytes agree.
The null literal at 0x459f48, conversion and collection edges above,
cleanup at 0x26a8750 and unwind edge at 0x63f0a50 are checked. The
adapter takes a reference to an optional nested vector of u128 before
converting to Alloy quantities. This source is sufficient in the probe.
The original Rust type spelling and private dependency graph remain open.

## Limits

The 295-byte string helper and 213-byte scalar adapter qualify in full.
Low gives 66 bytes for the scalar adapter. The control reward adapter
measures 231 bytes in full, 245 in jem and 147 in low against 267 in
the node. The conversion helper body, caller types, outer fields, transitive
helper data, allocator and unwind integration remain open. No helper
credit, private fork inference or acceptance gate change.
