# RE-011 #3917: Bridge2 `dvs` MessagePack bytes from the #115 writer 0x3c6f090

- Component ID: `bridge` (issue #3917; behavior of a Bridge2 state member that had no Rust encoder)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `5de5e7f0fb` (origin/main); no reference source copied
- Claim status: interpreted behavior (the target bytes run by `tools/x86_115.py`); a Rust encoder
  compared byte for byte with every interpreted row
- Scope included: `0x3c6f090` and everything it reaches (28 FDEs, `functions.tsv`), among them the
  sequence writer `0x4193a90`, the address key writer `0x37c3db0`, the value writer `0x44d5af0`, the
  Time `collect_str` body `0x41b0a80` shared with `dvp`, chrono and core::fmt, rmp writers, RawVec
  growth. Both forms of the map: deque rows and a B-tree of height 0 and 1.
- Scope excluded: allocator and libc memory functions (served by Python as in
  `RE-011-i3917-bridge-dvp-rmp`, whose `verify.py` this one imports); B-trees of height 2 or more;
  more than `u32::MAX` rows; what `dvs`, `nv`, `ne`, `ms` mean and when rows change. No byte-window
  or gate claim.

## Reproduce

```
python3 research/work-items/RE-011-i3917-bridge-dvs-rmp/verify.py          # compare
python3 research/work-items/RE-011-i3917-bridge-dvs-rmp/verify.py --write  # regenerate
cd src/bridge && CARGO_TARGET_DIR=../../work/target-bridge \
  cargo +1.95.0 test --offline --locked --test dvs_rmp_emulated
```

About 30 s. Static only; the node is not executed. `offline.log` holds the outputs, the target
byte-patch controls and four Rust mutation runs.

## Evidence

Join (checked from ELF bytes by `verify.py`): `0x44d25f5` loads `0x7d0a0d` (`dvs`, length 3) for the
key writer; `0x44d2613` `lea 0x180(%r14),%rsi`; `0x44d2620` `call 0x3c6f090`; `0x3c6f15d` calls
`0x4193a90`. The value writer `0x44d5af0` loads its keys `ms`, `nv`, `ne` from `0x7d30cb`,
`0x7d30cd`, `0x7d30cf` in that order.

Observations:

1. `0x3c6f090(rdi=result, rsi=map, rdx=serializer)`: word 0 equal to `0x8000000000000000`
   (`0x3c6f0a1` `jno` after `neg`) selects a B-tree with root +8, height +0x10, length +0x18;
   otherwise the map is a deque (cap +0, ptr +8, head +0x10, len +0x18) of 0x38-byte rows
   (`0x3c6f103..0x3c6f111` `imul $0x38`), walked from the normalised head and then the wrapped slice.
2. Either form is written as one array (`0x9n`/`0xdc` header with the row count) of two-element
   arrays `0x92 [key, value]`, in deque order or B-tree key order. It is not a MessagePack map.
3. Key: the 20-byte address at row +0 as `0x` + 40 lowercase hex digits (`d9 2a`). Row bytes
   +20..+24 are never read (filled with `0xa5` in every run).
4. Value (row +24; in the tree, the 32-byte value array of the node): `nv` u64 +0, `ne` u64 +8, `ms`
   time +16 (12 bytes, as in `dvp`; date word 0 = absent). Written in the order `ms`, `nv`, `ne`;
   a field is left out when absent or zero; the header counts the fields kept, `0x8n` with keys
   when the struct-map flag is 1, `0x9n` without keys otherwise. So in the compact form a lone `nv`
   and a lone `ne` give the same bytes (`[x]`).
5. B-tree node as the #115 iterator reads it (found by interpretation, every row then matched):
   values +0 (11 x 32 B), parent +0x160, keys +0x168 (11 x 20 B), parent index +0x244, length
   +0x246, leaf size 0x248, child edges +0x248.

Example (`tree-single-7`, named): `91 92 d92a "0xcbd2…50" 83 a2"ms" b3"1970-01-01T00:00:00" a2"nv"
ceffffffff a2"ne" cc80`.

Table (`oracle.tsv`, 132 rows): per struct-map mode, 3 empty maps (deque, deque with dangling head,
tree), 24 single-row maps in each form covering the 8 omission combinations, 6 times and 10 integer
widths, 7 deque shapes (2 to 20 rows, wrapped and unwrapped) and 8 B-trees (2 to 40 rows; 12 and
more use an internal root over leaves).

Target byte-patch controls (`controls.tsv`): row stride `0x3c6f106` 0x38 -> 0x30 (all 12 rows with a
nonzero head stop), head normalisation `0x3c6f0dc` `cmovae` -> `cmovb` (all 62 nonempty deque rows
stop), form test `0x3c6f0a1` `jno` -> `jo` (126 of 126 stop).

## Implementation and comparison

`src/bridge/src/dvs.rs` (new, MIT): `DvsValue { nv, ne, ms: Option<BridgeTime> }` and
`encode_dvs_msgpack(&SmallMap<[u8; 20], DvsValue>, named, out)`, on the crate's existing `SmallMap`
(`Flat` deque / `Tree` B-tree) and the `dvp` time text. `put_uint` in `eth_event.rs` becomes
crate-visible.

`src/bridge/tests/dvs_rmp_emulated.rs`: 132/132 rows byte-equal (deque rows also from wrapped
storage); all 8 omission combinations occur; controls: the other mode, reversed order and writing
zero fields each differ from the oracle. Rust mutations (header always 3 fields, zero fields
written, `ne` before `nv`, raw key bytes) each fail (`offline.log`).

## Results and limitations

- 132/132 interpreted rows equal in Rust; 3/3 target controls and 4/4 Rust mutations detected.
- Not covered: B-trees of height 2 or more (same iterator, not run), more than `u32::MAX` rows,
  semantics of the member; `Bridge2State` still has no `dvs` member.
- No gate change requested.

Next question: `dvpd` (f64 at +0x1c0, writer `0x4199450`), then hold `dvp`, `dvpd` and `dvs` on
`Bridge2State` and compare the whole `0x44d2370` output.
