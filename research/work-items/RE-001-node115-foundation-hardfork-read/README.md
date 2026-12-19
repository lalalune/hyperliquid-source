# RE-001 #3906 | hardfork_hashes read counter at 0x5647720

- Component ID: foundation (`base/src/bucket_guard.rs` family of issue #3906; lead owner in
  [double-claims.tsv](../RE-001-node115-function-owners/double-claims.tsv), shared with node-runtime).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: c260e052ca. Static object comparison; neither the node nor the probe is executed.
- Claim status: bytes, extents, destinations, CFI and LSDA are observations. The result type, its field
  names and the dispatcher stand-in are layout inferences. One new window; no gate change.

## Question

Issue #3906 lists nine `bucket_guard.rs:118` functions. Five are registered by the RE-012 node-runtime
packets. `0x5647720` (1,656 B), the only direct callee of the slow ABCI driver's `hardfork_hashes`
read (`0x5a34472`, see [RE-008-hardfork-hashes-115](../RE-008-hardfork-hashes-115/README.md)), was
unregistered. Is it the same reader as the registered `0x5647da0`, and what result type does it carry?

## Observations

- The `.eh_frame` FDE record at `0x136714c` gives the complete extent `0x5647720..0x5647d98`;
  LSDA 68 bytes at `0x3ba8e0`; personality slot `0x64efa28`.
- Entry: `rdi` result, `rsi` runner, `rdx:rcx` the `&str` name. The capture at `rsp+0x10` is
  `(runner, runner, &name)` and `0x4e46b50` is called with `edx = 1` and the result at `rsp+0xc8`
  (`0x5647741..0x5647767`). This is the three-word `Capture` of the RE-012 `reader!` macro.
- After the call the body is the inlined bucket-guard update of `0x5647da0`: byte lock `+0xb50`,
  UTC via slot `0x64e0990`, divide by `+0xb58`, strict compare with `+0xb60`, name
  `slow_abci_engine_read_increment` (`0x92a7f5`, 31 B), (0.01, 0.05) at `0x453530`, observer entry
  `0x51eaff0`, Location `0x64aa860` = `base/src/bucket_guard.rs:118:21`, saturating count `+0xb68`.
- The result is 128 bytes: eight 16-byte moves to `[r15]..[r15+0x70]` (`0x5647be4..0x5647c47`).
- Cleanup `0x5647d4d`: `xor eax,eax; cmp rax,[rsp+0xc8]; jo` skips the drop when the first word is
  `0x8000000000000000`, otherwise `call 0x5637a00`. That is an inlined `Option` niche test on a
  `Vec` capacity. `0x5637a00` (48 B, three direct callers: `0x54449e9`, `0x5444c9d`, `0x5647d61`)
  frees two byte buffers at `+0` and `+0x18`.
- The 40 relocation destinations equal those of `0x5647da0` (registered by
  [RE-012-node115-replay-counter-5647da0](../RE-012-node115-replay-counter-5647da0/README.md)) with
  the dispatcher `0x4e45700 -> 0x4e46b50` and the drop `0x562a660 -> 0x5637a00`, and with one
  (drop, `_Unwind_Resume`) landing pad fewer: both unwind edges share the niche-tested drop.

## Implementation and comparison

[build.sh](build.sh) stages the RE-012 probe unchanged (`read.rs`, `related.rs`, its `build.sh`) and
appends [hashes.rs](hashes.rs): one more `reader!` instance returning `Option<Hashes>`, where `Hashes`
is `#[repr(C)] { Vec<u8>, Vec<u8>, u64, u64, [u8; 32], [u8; 32] }` (128 B; the split of the last 80
bytes follows the RE-008 worker table and is not otherwise constrained), plus `sink(Hashes, Hashes)`,
a second owner of the payload. Rust 1.95.0, opt-level 3, overflow checks, 16 codegen units, ThinLTO,
the same flags and dependencies as RE-012.

[verify.py](verify.py) reuses the RE-012 checker (`census.check`). Result (raw log:
[offline.log](offline.log)):

| Window | Bytes | Raw equal | Outside fields | Fields | LSDA | CFI |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x5647720..0x5647d98` | 1,656 | 1,526 | 1,496 / 1,496 | 40 (160 B) | 68 B equal | equal |

- Every field resolves to the destination listed in [records.json](records.json): literals and the
  two f64 constants equal the node bytes, the Location record is checked (probe site
  `reader/timed.rs:40:22` mapped to the node's `bucket_guard.rs:118:21`), the lazy-force vtable
  words point to `0x56202f0`/`0x56139b0`, GOT slots resolve to the same functions as for RE-012.
- Two clean builds give identical models. All 1,656 single-bit flips and two length changes are
  rejected. The probe's `drop_in_place::<Hashes>` equals `0x5637a00` outside its two GOT fields
  (that window is already registered as `node115-fde-twin-5637a00`; no new credit).
- Control (`HASHES_VARIANT=nosink`): without `sink`, the payload drop glue is not kept out of line,
  `drop_in_place::<Option<Hashes>>` is called whole and the reader is 1,663 bytes; rejected.
- [tests/test_node115_foundation_hardfork_read.py](../../../tests/test_node115_foundation_hardfork_read.py)
  replays the stored body and rejects a redirected dispatcher and a changed niche-test displacement.

## Results and limitations

- New window `node115-foundation-hardfork-read-5647720` in `research/byte-windows/fp-foundation.json`
  (1,656 B, relocation-qualified, not raw-equal).
- Unknown: the real names of the result type and fields, the error/none meaning of the niche value,
  and the dispatcher `0x4e46b50` internals (registered elsewhere). `sink` is a build device standing
  in for the node's other two callers of `0x5637a00`; it is not a claim about their code.
- Remaining `bucket_guard.rs:118` functions of the issue list: `0x4229fe0`, `0x422c960`, `0x422d420`
  (`reset_recent_ois`, `median_risk_free_rate`, `median_reference_oracle_px` wrappers), and the two
  RE-012 extent mismatches `0x5648a30`/`0x5649060`.

## Reproduce (repository root)

```sh
bash research/work-items/RE-001-node115-foundation-hardfork-read/reproduce.sh   # builds into work/re001-hardfork-read
(cd research/work-items/RE-001-node115-foundation-hardfork-read && sha256sum -c MANIFEST.sha256)
```

New code is MIT.
