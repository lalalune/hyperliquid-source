# RE-010 #3924: Inner::spot_deploy (0x5439d70) partial rebuild, structural near miss, no window claimed

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Status: **partial**. The rebuild is 2,809 B against the 2,864 B #115 FDE 0x5439d70..0x543a8a0, so no byte window is
  registered. This packet keeps the source and the measured distance so the next attempt starts from it.
- Static ELF reads and an offline rustc 1.95.0 build only; the node was not executed.

## Reproduce

    sh research/work-items/RE-010-i3924-spot-deploy-partial/build.sh OUTDIR
    NS=1 python3 research/work-items/RE-010-i3924-spot-deploy-partial/compare.py OUTDIR/sd spot_deploy 0x5439d70 2864 0 40

compare.py disassembles both bodies with capstone, replaces branch/call targets and rip-relative operands by
placeholders (with NS=1 also rsp displacements) and reports a difflib ratio over instructions. All numbers below
are in offline.log.

## Observations (offline.log)

- Instruction-level ratio 0.948 with rsp displacements normalised (534 of 566 target instructions in equal runs);
  0.858 without that normalisation (483 of 566). Earlier versions of this packet: 0.820 / 0.749 (first), 0.902 / 0.813.
- Frame: sub rsp,0x208 in the rebuild, sub rsp,0x1e8 in #115.
- The 16 jump-table arms of the rebuild sit in the same address order as in #115, and the first 12 arms in address
  order (up to the RegisterHyperliquidity arm at 0x67f) start at the #115 offsets (first jump table, offline.log hunks).
- The function at 0x5439240 has the same length (2,864 B); 92 raw bytes differ between the two bodies (offsets in
  offline.log). Against the rebuild it scores 0.849 (478 of 566) without rsp normalisation.
- Remaining hunks (offline.log): frame size; class gate cmp cl,3 / jae in #115 against cmp cl,2 / ja; the
  RegisterHyperliquidity n_orders / n_seeded checks (inline in #115 with cmp qword [..],0 / je and a 0x154 error that
  zeroes bytes +2..+8; placed out of line here); the shared token error block; SetDeployerLabel string move before
  the set_label call (#115 copies the clone to a second slot); Msg error register order.

## Source devices that moved the score (measured with this harness while editing; only the final state is logged)

- Results of the second call in an arm kept as a temporary of the same statement (set_share(ex, t, parse_share(..)?)?
  and Ok(Success::A8(register_token(ex, &user, check_spec(..)?, ..)?))): #115 keeps those call results in their own
  0x70-byte stack slot (rsp+0xc0) with an inline Err copy; separate let bindings share the first slot.
- The 100-byte string cap written as len().min(101) == 101 (cmp 0x65 / jae as in #115); the plain <= and > forms
  give cmp 0x64 / jbe.
- ActionError::TooLong (0x158) without a payload. The pointer that #115 stores at +0x18 for some TooLong sites (and
  not for others) is the Ok reference of the validating helper leaking into the undefined payload bytes; with a
  payload-less variant the rebuild stores it at the same sites.
- UserGenesis: first vec cap as an explicit len() > 10_000 test, the second through the helper, both passed on with
  as_slice(); token copied to a local before ex.meta.validate_token (load order as in #115).
- The +0x7b8 flag modelled as Option<bool> compared with Some(true) (cmp byte [..],1 / jne as in #115).
- Harness fix: the Annotation::clone stand-in returned mem::zeroed(), which LLVM treats as unreachable for a String;
  it now returns an empty Annotation.

## Inferences (not proved by this packet)

- 0x5439d70 is Inner::spot_deploy of the roots::dispatch state, by its method name in
  research/work-items/RE-010-node115-inner-dispatch/records.json. Its jump table at 0x9244a0 (16 arms) follows the
  variant order of SpotDeployAction in src/node115-alt-trading-action-deserialize/src/deploy.rs; the harness enum
  copies that order with plain field types (token u64, strings as String, users as [u8; 20]).
- 0x5439240 is likely the same source instantiated for the recording state type, with field displacements shifted;
  the 92 differing bytes have not been classified.
- Callees are stand-ins (ext.rs GOT-style helpers and local stubs with unique bodies so MergeFunctions keeps them
  apart; every stub address is taken in main so constant arguments survive IPSCCP).

## Unknowns and next steps

- The class gate, vec cap and n_seeded residuals did not move with any spelling tried (if/else, match, matches!,
  min device, Option<bool>, u8 class, 6 or 8 class variants).
- Owner of the extent: action-dispatch (method of the dispatch state). Twin 0x5439240 is on action-wire part lists.
