# RE-007-i3920-order-admission-b99: order admission check 0x2753840 and copy 0x5aed270 (relocation-qualified matches)

Status: **matches outside relocation fields**. Two node 115 functions, 554 B each (complete .eh_frame FDEs
0x2753840..0x2753a6a and 0x5aed270..0x5aed49a), are rebuilt from one source at the same length. Outside the two
4-byte relocation fields (8 bytes) every byte equals node 115 (546 and 548 raw-equal bytes; 0x5aed270's GOT
fields happen to share 2 bytes), and every single-byte change outside the fields is rejected. The former 2-byte
miss at offsets 473/477 (node 115 has cmp r12,0x270f; ja, the earlier rebuild had cmp r12,0x2710; jae) is closed,
see Inferences. Not registered: both extents were registered first by
[RE-007-node115-hip3-order-check-wire-id](../RE-007-node115-hip3-order-check-wire-id/README.md) (a different spelling:
wire id as a separate crate with a cold +100000 function). This packet is an independent second spelling that
gives the same bytes; see withdrawn.json. All numbers are in [offline.log](offline.log).

## Observations (from node 115)
- The two extents are equal outside the two GOT-relative call fields (check_cross slot 0x64e5a90 and memcmp
  slot 0x64dfb50 at offsets 252..255 and 318..321).
- The code is the one described in [RE-007-node115-hip3-order-check](../RE-007-node115-hip3-order-check/README.md)
  for 0x5aed4a0, except for one displacement: the mode byte passed to 0x4488820 is read from the stack-passed
  state pointer at +0xb99 (0x5aed4a0 reads +0x1709).
- Direct callers: 0x2753840 from 0x22e585a, 0x2894a69, 0x2d3a24e; 0x5aed270 from 0x517aa38, 0x57ca11a, 0x5a215fe.
  In RE-001-node115-function-owners/owners.tsv the callers belong to 0x22e56a0 dex-registry, 0x28946b0 assets,
  0x2d3a160 dex-registry, 0x517a670 assets, 0x57c9f60 dex-registry and 0x5a21510 dex-registry.

## Inferences
- The source in probe/l1/src/lib.rs is the RE-007-node115-hip3-order-check source with the state padding changed
  to 0xb99. Field and type names are stand-ins; only offsets, widths and control flow are observed.
- Attribution: owners.tsv lists 0x2753840 as lead component:exchange (inventory rule), so that window is filed under
  exchange. 0x5aed270 has no owner row of its own; two of its three callers are dex-registry, so it is filed under
  dex-registry. The twin 0x5aed4a0 is filed under orderbook by its own packet; the real owner of this check
  is not established.

- The wire-id spelling that closes offsets 473/477 needs two parts together: (1) the error arm calls a separate
  function cross that builds L1Error::Cross from wire of the asset and the status, and (2) wire is a range match
  (..10_000, then 10_000..99_900_000 with cold_path, then the rest). Observation from the lab, not proven for the
  original source: when wire is MIR-inlined into validate its blocks sit at the IR end and the selection DAG emits
  jb 10000, which block placement flips to jae 0x2710; inlined by LLVM through cross the main arm comes first
  and the compare is the canonical setugt 9999, giving ja 0x270f. The true source spelling is unknown; this is one
  spelling that produces the observed bytes.

## Controls (offline.log)
- --cfg and_guard (short-circuit zero-size guard), --cfg plain_wire (wire id without the cold hint, 550 B),
  --cfg mode_1709 (the state offset of the twin), --cfg old_wire (the earlier if/else wire, the former
  2-byte miss) and --cfg direct_cross (error built inline in validate) each compile to a body that does not
  match either target.

## Unknowns
- Whether the same two-part spelling also closes the identical 2-byte gap in RE-007-node115-hip3-order-check
  (0x5aed4a0) and RE-001-i3925-p01-perp-px-check (0x366c160); not tested in this packet.
- The real owner of this check (see Inferences).

## Reproduce
`python3 verify.py` checks the committed bodies and relocation fields; `python3 verify.py --rebuild` also compiles
the probe (rustc 1.95.0, release, codegen-units 16, ThinLTO, overflow checks) and the five controls.
