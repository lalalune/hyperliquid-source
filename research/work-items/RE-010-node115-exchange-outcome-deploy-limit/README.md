# RE-010 outcome deploy rate limit (node 115 0x3c0a180)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Authored by the risk worker (issue 3916). The window is attributed to the exchange component (deployment), not risk; see Attribution.

## Result

| Window | FDE | Status | Raw-equal | Relocation bytes | Non-relocation differences |
| --- | ---: | --- | ---: | ---: | ---: |
| node115-exchange-outcome-deploy-limit-3c0a180 | 476 B | relocation-qualified | 461 | 16 (4 fields) | 0 |

The complete FDE 0x3c0a180..0x3c0a35c reproduces from src/node115-exchange-outcome-deploy-limit (rustc 1.95.0,
opt-level 3, codegen-units 16, ThinLTO, overflow checks, post-ThinLTO object). CFI is equal (15 rows). Numbers are from
offline.log.

The four masked fields are each checked for what they select:

| Offset | Kind | node 115 target | Check |
| --- | --- | --- | --- |
| +0x35 | PC32 lea | 0x458500 | literal too many outcomes deployed today in our object and in node 115 (verify.py) |
| +0xe3 | GOTPCRELX call | 0x64dfb50 | memcmp import slot (as verified in RE-010-node115-exchange-deployer) |
| +0x141 | PLT32 call | 0x4554ae0 | VecDeque::binary_search_by; callee_compare.sh: our 455-B instance and 0x4554ae0 have equal normalized streams (137 instructions) |
| +0x1b3 | PC32 lea | 0x7bb3dc | literal too many outcomes deployed today for deployer on both sides (verify.py) |

Negative controls (verify.py, 5 rejected): a flipped non-relocation byte, the target window shifted by one byte,
the comparison without the relocation mask, and each literal check (swapping the two literals in packet.json fails,
tested in tests/test_exchange_outcome_deploy_limit_115.py).

## Observations

- Signature (sret, self, deployer: &[u8; 20], n: u64). It returns tag 0x191 with a (ptr, len) static string, or tag 0x1a2.
- The first check is daily: (+0x188).saturating_sub(+0x178) < n gives Err "too many outcomes deployed today" (32 B).
- The all-zero deployer address returns Ok without a lookup.
- The map at +0x140 has the L1Map layout: first word 1<<63 selects the BTreeMap path (inlined search, keys at node +0x378,
  memcmp of 20 bytes, values stride 0x50). Otherwise it is the sorted VecDeque path through 0x4554ae0 (stride 0x68,
  value at +0x18). A missing deployer counts as 0. Otherwise the u64 at value+0x38 is used.
- The second check is per deployer: (+0x190).saturating_sub(count) < n gives Err "too many outcomes deployed today for deployer" (45 B).
- The function has no direct callers. One RELATIVE pointer (GOT slot 0x64e7e30) is used by 9 indirect calls in
  6 FDEs (0x2c5fa80, 0x2c607e0, 0x2c60f60, 0x55db650, 0x55dc2b0, 0x55dcf10, 0x55dd690, 0x55dde10, 0x55de450). Their
  literals include question limit exceeded, outcome limit exceeded, too many active outcomes for deployer and
  incorrect question deployer (caller_strings.py).

## Inferences

- The callers are outcome/question deploy action handlers, so this is the exchange deployment path. That attribution
  comes from callers and literals, not from placement. Several RE-007 risk packets share this 0x3c0xxxx
  neighbourhood on placement alone.
- Field names (deployed_today, max_per_day, max_per_deployer_per_day) and the record field at +0x38 come from the
  error strings. The rest of the 0x50-byte record and the containing struct are padding stand-ins.
- The rebuild uses the same L1Map definition and get as src/node115-base/src/l1_map.rs. Its ActionError enum only
  places the static-string variant at tag 0x191 and the Ok niche at 0x1a2. The real error type is unknown.
- record_deploy (an L1Map::get_mut caller) is a build device. It gives VecDeque::binary_search_by a second caller so ThinLTO
  keeps it out of line, as in node 115. It is not a claim about node code.

## Unknowns

- The names and other fields of the containing state struct and of the deployer record.
- The 6 caller FDEs are not reproduced. No callee or caller beyond 0x3c0a180 is newly credited (0x4554ae0 is already
  registered as a rust-alloc dependency window).

## Reproduce

    python3 -B research/work-items/RE-010-node115-exchange-outcome-deploy-limit/verify.py            (offline check)
    python3 -B research/work-items/RE-010-node115-exchange-outcome-deploy-limit/verify.py --rebuild  (needs rustc 1.95.0)
    bash research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi.sh | python3 research/work-items/RE-010-node115-exchange-outcome-deploy-limit/cfi_compare.py
    bash research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callee_compare.sh
    python3 tools/fde_extents.py --release 115 --output-dir work/index
    python3 research/work-items/RE-010-node115-exchange-outcome-deploy-limit/callers.py 3c0a180
    python3 -m unittest tests/test_exchange_outcome_deploy_limit_115.py

No captured binary is executed.
