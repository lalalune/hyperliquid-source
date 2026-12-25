RE-002 vendored-crates-p16 (#11389): SpotUserState rmp Serialize, Vec<u8> writer, two #115 copies, unmatched same-extent candidate
================================================================================================================================

Scope: 0x3bff1d0..0x3bff708 and 0x4d786d0..0x4d78c08 (1336 bytes each, complete #115 FDEs). Component abci: the only
callers are the SpotClearinghouse user_states sequence writers 0x417a2c0 and 0x528bf30 (matched in
RE-002-node115-state-sequence-writers). Partial: NOT a match. Companion of RE-002-node115-vendored-p16-spot-user-state
(the 1093-byte copies 0x3bfed80 / 0x4d78c10, same single difference).

Observations (committed output, offline.log)
- Build: the committed RE-002-node115-outcome-spec-pretty harness, copied, with probe.rs inserted before trackers::run and
  probe_run.rs at its start, bin target, rustc 1.95.0, 8 codegen units (verify.py --rebuild). Two 1336-byte
  SpotUserState::serialize instances with one body (rebuilt.bin) and the same relocation sites.
- Against each #115 copy: 1238 raw-equal bytes, 96 relocation-field bytes, 2 bytes differ outside relocation fields, at +0x123 and
  +0x124: before the key "b" write #115 has "cmp byte [r14+0x1b],0; je", the rebuild "cmp byte [r14+0x1b],1; jne". The same
  difference as in the 1093-byte copies.
- Relocation destinations are decoded from #115 itself; the check is only that one symbol never reaches two addresses in a copy.
- 1240 one-byte corruption controls per copy move the differing count as expected.
- Negative results (same harness, 8 units unless named, not committed as builds; sizes from nm): the probe SeqMap<User, SpotUserState>
  in book.rs or in trackers.rs without the pins gives a 1394-byte instance with the #115 call shape (instruction ratio 0.885) whose
  ScaledAndRawVlm::serialize callee takes two promoted u64 arguments; the #115 callee 0x4d77290 takes &self. Codegen units
  4, 6, 10, 12 and 16 (probe in book.rs) give no 1336-byte instance. The RE-002-node115-state-sequence-writers builds exchange 6 and
  exchange 10 give 1260 and 1108 bytes (the S field there goes through an outlined serialize_field).

Build device (not a claim about #115 source)
- probe_run.rs takes the address of ScaledAndRawVlm::serialize for Serializer<Vec<u8>, DefaultConfig> and
  Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> through black_box, which stops ThinLTO argument promotion. In #115
  0x4d77290 has three callers (PerpUserState 0x4d70b50, this function, a tuple writer 0x53144a0), the inferred reason it
  keeps its &self signature there.

Unknowns
- Why #115 compiles the first field check as "cmp 0; je". The rebuild post-ThinLTO IR has the same shape for all three field
  checks (write block placed directly after the check); the #115 form fits a block order with the skip block next. Not found.

Reproduce: python3 verify.py (replay, no compiler) or python3 verify.py --rebuild (about 4 minutes).
