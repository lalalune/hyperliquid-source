# L1Map readers of the second crate copy, p06 row types with the preallocation helper (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only. Owner component: `foundation` (the `base/src/l1_map` reader shape).

## Change

The harness is a copy of [RE-001-node115-p06-l1map-readers](../RE-001-node115-p06-l1map-readers/README.md) with one
change, taken from [RE-005-i3912-l1map-rmp-visitors](../RE-005-i3912-l1map-rmp-visitors/README.md): both `L1Map`
visitors in `harness/l/src/l1.rs` take their row vector from `prealloc::rows_with_hint` (`harness/l/src/prealloc.rs`, a
module of its own) instead of an inline `Vec::with_capacity`. That is the shape of the readers in the second crate
copy at `0x596...` to `0x59c...`: the target keeps the capacity register in the zero-hint path.

## Result

Only the `second` feature build (`combos2.rs`, values dropped only as part of a row) gives a window no other packet
has. `census.py` is the p06 census script with a new prefix and shard (`plan.json`).

| Window | Bytes | Raw-equal | Symbol in this harness |
| --- | ---: | ---: | --- |
| `0x59b7a30` | 828 | 775 | `Rows<u32, R<C<String, L1Map<u64, [u64; 4]>, u64>, 1>>::visit_seq` over rmp `SeqAccess<ReadRefReader<[u8]>>` |

Its only caller is the registered rmp `any_inner` at `0x496c5e0` (call at `0x496c7c3`). The window was on the
foundation part lists, not on action-wire part 5; it came out of this build and is registered under `foundation`.

## Limits and negative results

- The value type is the p06 layout stand-in: size, alignment, spare tag values and destructor are fixed by the
  match; the field names, the real type name and the value decoder are not shown.
- Relocated fields are compared under a mask with the #115 fields; this is not a linked image.
- The default build (without `second`) gives no new window. Codegen-unit sweeps of this harness at 4, 8 and 32 units
  (default build) give no new window either (scratch runs, not in `offline.log`).
- `0x59bc1b0` (713 B, `Rows<u64, R<C<Option<Vec<[u64; 3]>>, u64>>>` rmp `visit_seq`, called from `0x48be2f0`) is
  721 B here. With the helper, the only remaining difference is the landing pad that frees the row value vector:
  #115 tests the capacity as signed (`test r12, r12; jle`), this build as `lea rax, [r12*2]; test; je`. Value types
  `Option<Option<Vec<[u64; 3]>>>` and a three-variant enum around the vector were worse (725 B and 699 B, scratch
  builds). Not registered.

## Reproduce

Toolchain `rustc 1.95.0`, offline, vendored crates only. `offline.log` holds the raw output of these commands.

```bash
P=research/work-items/RE-001-i3912-p06-l1map-readers-prealloc
RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --features second \
  --manifest-path $P/harness/Cargo.toml --target-dir "$TMPDIR/ppk2"
python3 $P/census.py --verify --rebuild "$TMPDIR/ppk2/release/deps"
python3 tools/run_tests.py --only tests/test_node115_p06_l1map_readers_prealloc.py
```
