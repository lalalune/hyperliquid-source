# RE-009 #3910: block store 0x5828a30 (1,355 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. One complete `.eh_frame` FDE, `0x5828a30..0x5828f7b`. Its only known caller is the archive
  forwarder `0x5b57860` ([function inventory](../RE-009-i3910-storage-function-inventory/README.md)).
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  Cargo builds only the vendored serializer (rmp-serde 1.3.0, rmp 0.8.14, serde 1.0.229; no registry crate in
  `Cargo.lock`). The harness crates are compiled with rustc directly.

## Question

[RE-009-i3910-storage-dec24-row-writes](../RE-009-i3910-storage-dec24-row-writes/README.md) matched two instances of a
generic row write and left this third one, which stores a block under its height. Which source gives its exact body?

## Observations

- All 1,239 bytes outside 29 relocation fields are equal. Every call and GOT destination was read from #115, and the 12
  callees listed in `verify.py` are pinned to their addresses. They include the key builder `0x57c48f0`, the log append
  `0x4e3a980`, the block encoder `0x5af60d0` and the block release `0x57e3180`.
- The function takes the block by value, reads the height at `+0x220` and releases the block on every path.
- The log row is passed by address, and the key builder is called, not inlined as in the two other instances.
- The unwind record is compared in [the companion packet](../RE-009-i3910-storage-dec24-block-write-unwind/README.md).

## Inferences from the build controls

Other spellings may give the same code; these are the ones that were needed here.

- Each branch of the encoder propagates its own error, `Ok(if named { to_vec_named(v)? } else { to_vec(v)? })`.
  Returning the two results unchanged gives 1,332 bytes (`neg_result`).
- The row count is added with an overflow test before the saturating add. A plain saturating add gives 1,340 bytes
  (`neg_saturating`). The `max(0)` that the two other instances need is not needed here.
- The row vector is collected from an iterator; `vec![row]` gives 1,365 bytes (`neg_vec`).

## Limits

- No single text gives all three instances yet: with the `?` of this encoder, `0x57c5120` no longer matches. The
  shared source is therefore not recovered.
- `Block` is a stand-in that fixes the offset of the height and has a release that may unwind. Its other fields are not
  the archive block. The tracker scan, clock, log and RocksDB wrapper are stand-ins as in the row-writes packet.
- The callee `0x51eb190` (1,625 B) is not matched. Only its address is checked.
- All names are inferred. Bodies are unlinked: destinations are checked, not placed. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-block-write
    python3 -B $p/verify.py --self-test --rebuild        (about one minute)
    python3 -m unittest tests/test_storage_i3910_dec24_block_write_115.py

`--self-test` rejects eight one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE
extent. `--rebuild` makes two full builds, each with its own empty `CARGO_HOME`, and requires identical output; the
three source controls must not match. `offline.log` is one run.
