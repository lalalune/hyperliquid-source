RE-016 / 3921: jsonrpsee sync-method call_once shims
====================================================

- Component: foundation, dependency vendored-crates (jsonrpsee-core). Upstream generic code, not
  first-party credit. The FDEs were on the info-api p01 part list by address proximity only.
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: 11 complete FDEs match outside their relocation fields, all newly registered in
  dep-vendored-crates-06.json. No progress gate is requested.

| FDE | Calls (closure body, not claimed) | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x2dd50d0..0x2dd5163 | 0x2d00810 | 147 | 127 | 20 | 0 |
| 0x2dd5170..0x2dd5203 | 0x2cffb40 | 147 | 127 | 20 | 0 |
| 0x2dd5210..0x2dd52a3 | 0x2d011b0 | 147 | 127 | 20 | 0 |
| 0x2dd5760..0x2dd57f3 | 0x2cffd50 | 147 | 127 | 20 | 0 |
| 0x2dd5800..0x2dd5893 | 0x2d01390 | 147 | 127 | 20 | 0 |
| 0x2dd5c60..0x2dd5cf3 | 0x2d009f0 | 147 | 127 | 20 | 0 |
| 0x2dd5df0..0x2dd5e83 | 0x2d01520 | 147 | 127 | 20 | 0 |
| 0x2dd60f0..0x2dd6183 | 0x2d018b0 | 147 | 127 | 20 | 0 |
| 0x2dd6190..0x2dd6223 | 0x2cff780 | 147 | 127 | 20 | 0 |
| 0x2dd64a0..0x2dd6533 | 0x2d00290 | 147 | 127 | 20 | 0 |
| 0x2dd6540..0x2dd65d3 | 0x2d016d0 | 147 | 127 | 20 | 0 |

Total 1617 B compared, 1397 raw-equal, 220 relocation bytes. Numbers come from verify.py;
offline.log holds the recorded run (a rebuild in an empty directory, 8 negative controls).

Observed
--------

- Each FDE is the call_once slot of a dyn Fn vtable (RELATIVE relocations in .rela.dyn): drop, size
  8, align 8, call_once, then call_mut and call both holding the function the shim calls. verify.py
  checks every vtable.
- The shim copies two 24-byte arguments and keeps two words in registers, calls the closure body
  with a reference to the captured Arc, then releases the Arc (drop_slow through the GOT, with an
  unwinding path that ends in panic_in_cleanup). This is the closure jsonrpsee-core
  RpcModule::register_method boxes for a sync method: Fn(Id, Params, MaxResponseSize, Extensions)
  capturing ctx: Arc<Context>.
- The closure drop in each vtable releases the same Arc as its shim. Nine shims use GOT slot
  0x64e6eb8 (drop_slow 0x5a8d150); 0x2dd5170 uses 0x64e6ea8 and 0x2dd5df0 uses 0x64e6eb0, two
  slots whose drop_slow is the same function 0x5a8c0f0. So the node has three context types.
- Rebuilt with jsonrpsee-core 0.26.1 (the version RE-011-i3922-jsonrpsee-methods-drop uses), rustc
  1.95.0, thin LTO.

Inferred or unresolved
----------------------

- Build settings that are part of the model: the context types live in another crate (so drop_slow
  is called through the GOT, 6-byte calls), and their drop can unwind (a boxed dyn field), which
  keeps the panic_in_cleanup landing pad. Without them the shim is 141 or 145 bytes (offline.log of
  this packet does not record those trial builds).
- The method bodies (the called functions) and which RPC methods they serve are not claimed here.
  Neighbouring registered windows name evm-rpc methods; the harness callbacks are stand-ins. With
  nine shims on one context, which harness closure is bound to which node body is not determined
  by the bytes; verify.py only requires one address per symbol.
- Context type names are stand-ins (ctxlib::Ctx, Ctx2, Ctx3).

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of the harness. No captured code is
executed.

    (cd research/work-items/RE-016-i3921-jsonrpsee-sync-method-shims && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-016-i3921-jsonrpsee-sync-method-shims/verify.py --rebuild --self-test
    python3 -m unittest tests.test_jsonrpsee_sync_method_shims_115 -v

rebuild_match.py is a copy of the module in RE-006-i3921-l4-snapshot-serialize. New code is MIT.
