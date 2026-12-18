# RE-001 #3929 · AgentTracker defaults in the L1 inventory

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work at `e8398345f8ca27a2cc60595f7031bc1f887f523a` plus the
[seven inventories](../RE-001-node115-seven-component-closure/README.md)
and [deployer pair](../RE-001-node115-deployer-pair/README.md).
All addresses are ELF VAs. No gate request.

## Evidence

The [state type probes](../RE-008-alt-state-type-decoders/README.md)
left two equal-length AgentTracker readers with scheduling differences.
The sequence visitor had a separate register allocation difference. The
five maps include three defaulted fields, so I tested how the Rust harness
constructs an empty map. In a private build copy only, SeqMap delegates
to IndexMap::default(), which uses with_capacity_and_hasher(0, S::default())
in indexmap 2.7.1. The original calls with_hasher(S::default()).

The unmodified harness differs at +8085 and +8088 in 0x315a860. Two adjacent
xor instructions clear r14d then r12d where #115 clears r12d then r14d.
At 0x2f94e10 six bytes differ, starting at +1385 where the rebuilt load
uses rbp and #115 uses rbx. Both controls use the same masks as the new
build. The new build changes those bytes without any instruction mask.
This establishes a reproducible empty-map implementation. The spelling
of the original source remains unknown.

| Start | Complete bytes | Raw equal | Equal outside fields | Disposition |
| --- | ---: | ---: | ---: | --- |
| 0x315a860 | 13,730 | 13,005 | 12,966 | L1 AgentTracker reader |
| 0x4a92560 | 13,730 | 13,004 | 12,966 | compared only |
| 0x2f94e10 | 3,055 | 2,791 | 2,781 | L1 byte-sequence visitor |
| 0x2b6c660 | 411 | 395 | 395 | vendored indexmap insert_full |
| 0x26eeb60 | 1,112 | 1,020 | 1,020 | already registered inner insert_full |

[census.json](census.json) gives the raw difference offsets, compiled
symbols, digests, operands and controls. Each calls row gives caller start,
exclusive FDE end, instruction address and bytes, destination and exclusive
end. Callers at 0x2fd7260 and 0x32caf70 reach 0x315a860. The same object
section relocation at +4588 goes to the compiled 3,055-byte visitor.
In the other copy, reached from 0x4827e70 and 0x49da420, the destination
is 0x47e7620, only 3,026 bytes. The drop at +8693 changes from 0x3029af0
to 0x4875f20. One compiled reader earns just one registration.

Both readers name user_to_main_agent, user_to_extra_agents, agent_to_user,
address_to_nonce_set and user_to_pending_agent_removals. All five jump
tables pass the label check in each. The fourth map has an independent
[JSON field path](../RE-010-node115-nonce-map-identity/README.md).
The script rechecks both calls in 0x1ed1180 through 0x1e2e860 and
0x2b54560 to 0x2b6c660. Two more visitors call the same insertion helper.
Its two 16-byte constants agree, its first call goes to 0x2b41610 and
its second to 0x26eeb60. Rebuilding the latter from the same Address and
NonceSet types supports the specialization. This is a shared library
boundary, excluded from L1 credit. The AgentTracker assignment follows
[agent_tracker.rs](../RE-001-i3914-l1-shared-residual-ownership/README.md)
and the prior L1 proposal, superseding the exchange allocation in the
state harness type list.

## Implementation and comparison

Only four-byte PC32, PLT32 and GOTPCREL fields and two named GOTTPOFF
IE-to-LE relaxations are excluded. At visitor offsets 482 and 1181 the
RandomState KEYS loads become register-preserving immediate moves of
-1104. The repository comparator verifies the three rewritten instruction
bytes at each field. The replay rejects a changed destination register,
bit flips at the first and last unmasked bytes, shifted calls and interior
entries. [unwind.json](unwind.json) gives identical interpreted CIE and
CFA rows in both builds and #115. Source FDE selection uses the section
relocation of the initial PC. Only PC base and whitespace are normalized.

The 1,194-byte AgentTracker drop still differs from 1,275 bytes at
0x3029af0. Full callee identity, relocated data and vtable contents,
external bindings, physical TLS placement, LSDA, encoded unwind bytes
and the production build graph remain open. Nothing was linked or run
from the target. No behavior or whole-ELF identity claim.

## Inventory delta

[update.json](update.json) applies the frozen catalogue and both new
registration packets to the original member list, retaining its ownership
limits and the earlier six staking additions. It checks each retained
extent and owner, lists changed entries with referrers, and adds 21 new
first-party ranges with [outbound edges](xrefs.tsv). In this table open
means lacking a registered comparison. 0x4a92560 stays open under that
definition despite the probe above.

| Component | Proposed | Raw | Relocation only | Open |
| --- | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 191 | 13 |
| evm | 571 | 168 | 304 | 99 |
| staking | 734 | 341 | 353 | 40 |
| dex-registry | 616 | 180 | 426 | 10 |
| l1-shared | 607 | 49 | 508 | 50 |
| info-api | 527 | 99 | 418 | 10 |
| evm-rpc | 161 | 10 | 131 | 20 |
| Disjoint union | 3,564 | 991 | 2,331 | 242 |

These are proposals. Unrooted code, indirect edges, inlined libraries,
prior shared-source comparisons and unresolved owners outside these
sets preclude a full denominator. No progress gate changes.

## Reproduce

Run from the root with Git history, materialized inputs, rustc 1.95.0,
GNU binutils 2.42, Python 3.12, pyelftools 0.33 and Capstone 5.0.7.
The builds use three jobs each in sequence. The state harness is copied
with its vendored Cargo configuration and lock. Only post-ThinLTO
relocatable objects are inspected. Use fresh output directories.

```sh
p=research/work-items/RE-001-node115-agent-map-default
for name in tracker3-control tracker3-repeat tracker3-second; do
    bash "$p/build.sh" "$name"
done
python3 -B "$p/compare.py"
python3 -B "$p/unwind.py"
python3 -B "$p/update.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Each Python replay accepts --write for its own records. For incremental
rechecks update.py --cache uses the original packet's scan. Registration
uses the same census.py command with --register followed by make catalogue.
Next test whether different drop inlining explains the shorter upper visitor.
