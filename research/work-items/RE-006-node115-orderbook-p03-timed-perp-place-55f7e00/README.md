# RE-006 node #115: timed perp order placement 0x55f7e00 (partial, unequal extent)

Component: exchange. Perp twin of the timed spot placement in
research/work-items/RE-006-node115-orderbook-p03-timed-spot-place-55f8b70.

## Observations (from #115 disassembly; numbers recorded in offline.log and compiled.json)

- 0x55f7e00..0x55f852a, 1,834 B, frame sub rsp, 0x268. Same environment as the spot placement: one_in(50)
  sampled timing around the call, placed / accepted saturating counters, observer placed / rejected slots.
- No listed-asset test. The dex index is asset / 10_000, checked with perps.get(di).ok_or(NoDex 0x156).unwrap();
  the eager error is built and dropped on the Ok path (callee 0x44e0810).
- Placement is place_perp 0x5591630 (sret, exchange, user copy, false, dex index, &kind, request by pointer).
- Observer path: dex book 0x5b03a10 (asset, exchange), bbo 0x50eaf10.

## Result (partial)

record.py builds lib_jem.rs with rustc 1.95.0 (rlib at 256 codegen units, thin-LTO bin, post-LTO object read;
nothing built is run). The perp body ob_timed_t55f7e00 is 1,736 B with frame 0x248. 195 of 342 #115 instructions
are equal with registers masked (158 with operands exact). This is NOT a match.

## Inferences and unknowns

- The request layout (Req, repr(C): order 0x48, src 0x60, &ak, &user) and the AK pair (asset, kind 2) are inferred
  from stack stores; names are guesses. Callees are placeholders with the target call shape.
- Main known gap: #115 copies src into the request after the NoDex error drop and before the user/ak copies, and
  keeps a 0x268 frame; the build merges slots (0x248). Spellings tried (let-bound src, blocks, field order,
  deferred lets) were all further away.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-55f7e00/record.py --out SCRATCH

tests/test_orderbook_p03_timed_perp_place_55f7e00_115.py checks the bodies, the record and the registry window.
