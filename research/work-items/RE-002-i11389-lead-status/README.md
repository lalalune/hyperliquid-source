# RE-002 · #11389 · status of the 33 addresses named in the issue's original leads (item 3)

Target: Linux x86-64 node #115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Every number below is in offline.log (run at 12e3398f7c against the catalogue byte-coverage.json
of that commit). No window, byte or credit change.

## Observations

- leads.py takes every address in the "Original leads" list of #11389 (revm, h2, alloy-trie, rayon, hashbrown,
  indexmap, clap, idna, jsonrpsee-core, serde_json pretty writers: 33 addresses). Each is the start of a
  node #115 unwind-index entry. For each, it reads the catalogue windows that overlap the entry
  (start .. next indexed start) and checks that any bytes not covered are only int3 or nop alignment fill.
- 22 leads are covered entirely by relocation-qualified windows (any uncovered bytes are int3/nop padding):
  the h2 pop_frame/poll_complete copies 0x1523050, 0x1762510, 0x2a73f60, 0x2a76af0, 0x16ea7c0 and 0x2b47cc0,
  alloy-trie 0x430d990 and its three HashBuilder::update copies, rayon 0x3b84d00, clap 0x1630c90/0x1648390,
  idna 0x2e9ef80, jsonrpsee-core 0x22d02d0, serde_json 0x25266c0, 0x2608420, 0x2558880, 0x252d310, and
  0x18a0b40, 0x54f80a0, 0x550e710 (see the owner note below).
- 11 leads have no window: 8 revm and 3 h2/hyper, 190,032 B by unwind bound:
  0x433e7a0 22,688 · 0x4345480 22,304 · 0x29a1290 19,776 · 0x2962aa0 19,120 · 0x54647c0 18,112 ·
  0x4326360 11,168 · 0x29837a0 11,152 · 0x5460930 10,416 (revm); 0x151d0f0 21,552 · 0x2a66330 17,200 ·
  0x2a7c890 16,544 (h2/hyper).
- Each of the 11 is allocated to a part list (allocated by address proximity, not ownership):
  0x433e7a0 action-wire-p04, 0x4345480 evm-p01, 0x29a1290 risk-p01, 0x2962aa0 action-dispatch-p01,
  0x54647c0 vendored-crates-p20, 0x4326360 vendored-crates-p17, 0x29837a0 info-api-p01, 0x5460930 risk-p02,
  0x151d0f0 vendored-crates-p01, 0x2a66330 info-api-p01, 0x2a7c890 assets-p01. (Read from the box's part
  lists, which are outside the repository; this line is not reproduced by leads.py.)

## Owner note: three leads named in the issue are not the crate code the issue said

- 0x54f80a0 and 0x550e710 ("indexmap: 1,906 bytes x7") are registered as first-party action-dispatch windows,
  "recording wrapper" and "timed wrapper" for action 86 vote_l1_hash (RE-010-node115-timed-recording-wrappers-wave3).
  The bodies inline indexmap code, but the function is the first-party generic wrapper; no dependency tag is right.
- 0x18a0b40 ("hashbrown: 1,449 bytes x13") is registered as core::ptr::drop_in_place<trackers::FundingTracker>,
  dependency rust-core: drop glue of a first-party type that inlines the hashbrown table drop.
- Inference: the issue's crate names for these came from panic-location and neighbour leads; the registry labels
  are the better owners. The "x7"/"x13" sibling clusters are not rechecked here.

## Not done

- The sibling members of the shape clusters (rayon 1,222 B x19, hashbrown x13, indexmap x7 ...) are not joined:
  only the named first members are checked. The part lists carry the uncompared siblings.
- Ownership of 0x433e7a0/0x4345480/0x151d0f0/0x2a66330: RE-002-i11389-revm-h2-lead-owners.

## Reproduce

    python3 -B research/work-items/RE-002-i11389-lead-status/leads.py   (offline; rewrites leads.tsv)

The catalogue changes as windows land, so later runs may report more leads as qualified.
