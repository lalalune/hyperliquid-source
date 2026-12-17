# RE-012 (issue 3927): node 115 gossip_config.rs:113 load-or-default fallback 0x5644c40 (PARTIAL)

- Component: node-runtime (node/src/gossip_config.rs). Target: node 115 hl-node, SHA-256 a6e2897c...5301.
- FDE 0x5644c40..0x5644fc7 (903 B). Track-caller Location 0x64aaef8 = gossip_config.rs line 113 col 93.
- Status: PARTIAL. 161 target instructions, 160 model instructions. 130 align raw (stack displacements differ).
  With rsp displacements masked, 159 align and 2 hunks remain. No byte window is registered. The identity gate is unchanged.
- Toolchain: rustc 1.95.0, release, ThinLTO, overflow checks, codegen-units 4, -Zshare-generics=no,
  tikv-jemallocator 0.6.0, chrono 0.4.38 (features now), parking_lot 0.12.3. The captured binaries were not executed.
- Numbers come from records.json (verify.py --check) and offline.log (build, verify and experiments.sh output).

## Observations (binary)
- The argument is a one-byte chain, spilled to [rsp+0xf]. Its address goes to the tracker constructor.
- The loader is called through GOT 0x64e74d0 (to 0x5644fd0). Arguments are out, chain, and a pointer to a stack Option<String> holding None
  (niche 0x8000000000000000). The result tag byte 0x44 means Ok. The Ok value is the 8-byte pointer at +8.
- Err path: the 0x48-byte error is copied to [rsp+0x100]. Then, in order:
  - chrono Utc::now (GOT to 0x1629690) runs. A DelayedFormat with off = None is built with "%Y-%m-%dT%H:%M:%S%.3fZ" (0x929aed).
  - The LazyLock String at 0x64f0190 (Once state 0x64f01a8, Once::call 0x5c87d50) is read.
  - LimitedDisplay(format_args!("using default gossip config: {}")) is formatted with NodeError Display (GOT to 0x564ad60) and the
    adapter 0x582a220.
  - Everything is printed by std::io::_print (0x5c9b830) with template 0x43460d "{} WARN >>> {} @@ {}\n\n".
- Then a {String "override_gossip_config.json" (0x92a85b, 27 B), bool false} value goes to 0x57d2200 by reference.
  The other arguments are &chain and the Location. The 0x90-byte result is copied to [rsp+0x70]. [rsp+0x50..0x70] becomes {1, 1, 0, 0}.
  0xb0 bytes are allocated and the 0xb0-byte ArcInner is copied in. The error is then dropped (0x56309c0).
- Cleanup pads drop the DelayedFormat offset, the error, and the lock at [rsp+0x60] if handle_alloc_error unwinds.
  A final abort pad exists.

## Inferences (from the model, not proven)
- Shape: match load(chain, None) { Ok(c) => c, Err(e) => { warn!("using default gossip config: {e}");
  Arc::new(RwLock::new(Holder { 0, Tracker::new(FileSpec { path: OVERRIDE.to_string(), flag: false }, &chain) })) } }.
- The 16 zero bytes after the Arc counts are an 8-byte lock word plus one 8-byte zero field placed before the 0x90 tracker.
  The model reaches this with parking_lot::RwLock and a repr(C) holder. The assertion text "!res.read().root_node_ips.is_empty()"
  (no unwrap) is consistent with parking_lot. The real field and the reason for its placement are UNKNOWN.
  A plain struct puts the field after the tracker (experiments.sh: 157 masked-equal, 3 hunks).
- The target's abort pad requires drop glue on the unwind path that can itself unwind. The model gets this from a
  Box<dyn Any> field in the tracker stand-in. A nounwind field gives 158 masked-equal with 3 hunks.
- DateTime<Utc>::format (offset string built) is rejected: 193 instructions, 136 masked-equal.
  The target formats a NaiveDateTime, so the source probably calls naive_utc() or something equivalent.
- codegen-units 1 and 2 (156 masked-equal) and 3 (158) are worse. 4 and 8 give the committed result.

## Residual (unknown)
- Stack-slot colouring. The target puts the Utc::now result in the 0x198 slot that is later shared with the print arguments and the
  tracker output. The model gives it its own 12-byte slot. Other slots shift as a result, which accounts for most of the 19 raw hunks.
- One register choice. The target materialises lea r14,[rsp+0x60] before handle_alloc_error and uses r14 in the pad.
  The model computes the address in the pad. Size 891 vs 903 B.

## Files
- model/: clean-room crates. ext holds the stand-ins for the loader, NodeError (68 variants, repr(u8)) and the tracker types.
  node holds load_or_default, the track_caller constructor stand-in and LimitedDisplay (copied from src/node115-base). MIT.
- build.sh OUT: builds OUT/hl. verify.py --check | --model OUT/hl --check | --trial. experiments.sh OUT: single-change variants.
- model.bin: the model function body. records.json: comparison, facts, and 4 rejected controls.
