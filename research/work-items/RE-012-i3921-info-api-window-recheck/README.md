# RE-012 #3921: do the info-api windows registered on 2026-12-18 hold up against #115 bytes?

- Component ID: info-api
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: window set taken at origin/main `105f691f6e`; re-run at `4c2f04470f` (offline.log)
- Claim status: observation (independent re-check of existing windows). No new window, no gate change.
- Scope included: the 61 windows that `research/byte-windows/fp-info-api.json` gained or changed between origin/main `6bc3e49351` (last commit before 2026-12-18 05:00Z) and `105f691f6e`: 60 new, one changed. They come from 37 packets (`RE-012-info-*-115`, `RE-001-node115-info-request-owned`, `RE-012-i3921-clearinghouse-state-by-dex`, `RE-012-i3921-perp-dex-limits-result-drop`, `RE-015-i3921-validator-l1-votes-row-drop`) and cover 66,032 bytes in `0x229ac90..0x44a6312`. 34 are first-party; 13 are tagged vendored-crates, 9 rust-alloc and 5 rust-core.
- Scope excluded: rebuilding the packets' Rust sources (the comparison uses each window's recorded source bytes), and proof that a local callee is the same function as in the rebuild (stripped Rust symbols; see Results).

## Reproduce

```sh
p=research/work-items/RE-012-i3921-info-api-window-recheck
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --controls
```

Python 3.12.3 and Capstone 5.0.7. `verify.py` reads only the pinned ELF, `tools/byte_progress.load_registry` and the source and relocation records the windows cite. It asserts the node digest, re-derives every result and requires `records.json` to equal them. `offline.log` holds the run. Static parsing only; the node is never executed.

## Evidence

For each window, `verify.py` checks against the ELF:

1. `sha256(node[start:end])` equals `target_body_sha256`.
2. `[start, end)` is exactly one FDE. The start must be in the `.eh_frame_hdr` table and the FDE's `pc_begin + pc_range` must equal the end.
3. The source body digest matches, and the source and target bytes are equal outside the recorded relocation fields.
4. A linear Capstone decode of the target window ends exactly at the FDE end. Every recorded field is the whole 4-byte PC-relative operand of a decoded instruction: a RIP-relative disp32 or a rel32 branch or call. The field holds that operand's displacement. With `S = field - A + P`, a PLT32 field must have `S` equal to the address the instruction reaches. For other kinds, `S` (symbol plus offset) must lie in the same section as that address.
5. The address an instruction reaches must suit the relocation kind:
   - a GOTPCREL field reaches a `.got` slot that has a dynamic relocation;
   - a PLT32 field is a call or jmp rel32 to a function entry (an FDE start) or a PLT stub;
   - a `GLOB_DAT`, `JUMP_SLOT` or PLT stub symbol must agree with any symbol the row records;
   - a `RELATIVE` GOT slot that points into `.text` must point to an FDE start;
   - a recorded `dest` must equal `S` or the address reached.
6. Every rel32 or RIP-relative operand that reaches outside the window is covered by a relocation field.

Controls, run on the first window with plain relocation rows (`--controls`):

- flipping one target byte outside the fields;
- moving a field by one byte;
- changing an addend (by one on a PLT32 row);
- moving a recorded `dest` by eight bytes.

Each control must be reported as a problem, and each is.

Two decoder pitfalls showed up while writing the check. Both are handled in `verify.py`, and other packets that decode relocation fields may meet them:

- Capstone 5.0.7 reports `disp_size` 2 for 66-prefixed SSE forms with a RIP-relative operand, for example `66 0f 28 0d` `movapd`, `66 0f 5c 05` `subpd` and `66 0f 74 0d` `pcmpeqb`. `disp_offset` is right, and in 64-bit mode the displacement is always 32 bits. A check that trusts `disp_size` rejects valid fields: here, three in `node115-info-market-ntls-2ee6460` (`+0x19f`, `+0x242`, `+0x295`) and one in `node115-info-dex-orders-2c6f300` (`+0x95`).
- Constant-pool relocations can carry symbol plus offset. One example is `node115-info-market-ntls-2f16100` `+0x46`, which has addend 44, symbol `0x644428` and reaches `0x644458`. Another is `node115-info-raw-content-type-2ed92e0` `+0x94`, which has addend 12, symbol `0x458860` and reaches `0x458870`. A check that requires the address reached to equal `S` rejects these valid rows. The recorded `dest` of both rows is the symbol value.

## Implementation and comparison

No new implementation. The comparison is the one each packet registered, re-derived with a separate decoder and separate ELF parsing.

## Results and limitations

- Windows: 61 of 61 pass, and none is missing from the registry. 66,032 bytes. One window is raw-equal; the other 60 are equal outside their relocation fields.
- Relocation fields: 1,115, each a whole PC-relative operand. By the address they reach:
  - 485 function entries (FDE starts);
  - 296 `RELATIVE` GOT slots, all pointing to FDE starts;
  - 37 GOT slots with a dynamic symbol;
  - 46 PLT stubs;
  - 251 data addresses.
- Row symbols: 82 rows name a symbol that a GOT slot or PLT stub also names, and all 82 agree.
- Operands outside the windows: 0 reach outside the window without a relocation field.
- Limitation: for a local callee or GOT `RELATIVE` target, the check proves an FDE start, not that the start is the rebuilt callee. The node's Rust symbols are stripped. Per-callee identity still rests on each packet's own placement census.
- Limitation: sources are taken as recorded. Two-build reproducibility of each packet is not re-run here.
- No gate is requested.

Next question: do the same checks hold for the other 338 windows of `fp-info-api.json` and for the info-api windows in other shards (592 info-api windows in all)? And can each local callee be tied to a registered window, so that the callee identity is checked as well?
