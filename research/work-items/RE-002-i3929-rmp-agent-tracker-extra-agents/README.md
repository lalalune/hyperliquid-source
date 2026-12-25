# RE-002 #3929 | AgentTracker user_to_extra_agents MessagePack pair sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured program is read, never run.

Result: the two 3,687-byte rmp-serde `collect_seq` FDEs that write the AgentTracker
`user_to_extra_agents` field match a rebuild. Every byte outside compiler relocation fields agrees,
and each relocation resolves to the same referent for every use of one source symbol. One further
hit of the same build, a 275-byte `serde_core` `collect_str`, replaces an exact-copy entry. The
build uses one inlining hint in a copy of rmp-serde 1.3.0 (see Method). While this packet waited to land, RE-001-node115-agent-rmp-sequences registered both collectors
from its own harness, so this packet registers only 0x41b0d00 and stands as an independent
rebuild of the two collectors. This is a partial result for the vendored-crates module: no gate changes.

| Target (end exclusive) | Bytes | Caller in #115 | Registered as |
| --- | ---: | --- | --- |
| 0x22304b0..0x2231317 | 3,687 | exchange AgentTrackerRmp writer 0x2897160, call at 0x289724b | already registered (RE-001-node115-agent-rmp-sequences) |
| 0x415c1d0..0x415d037 | 3,687 | ABCI checkpoint AgentTracker writer 0x3c13960, call at 0x3c14ae0 | already registered (RE-001-node115-agent-rmp-sequences) |
| 0x41b0d00..0x41b0e13 | 275 | rmp-serde newtype serializer 0x419a5c0 (calls at 0x419a631, 0x41a03f1) | replaces node115-xcopy-41b0d00 |

All three belong to published crates (owner table: crate:rmp_serde and crate:serde_core) and carry
the dependency tag vendored-crates; they are not first-party credit.

## Observations (#115)

- 0x2897160 writes five named fields; the second, user_to_extra_agents, calls 0x22304b0
  (field order user_to_main_agent, user_to_extra_agents, agent_to_user, address_to_nonce_set,
  user_to_pending_agent_removals, as in RE-001-node115-first-party-serialize-wave5-census).
- 0x22304b0 reads a pointer at +8 and a length at +0x10 of its third argument, steps rows of 0x38
  bytes, takes the key at row+0x20 and a Vec (pointer +8, length +0x10) at row+0. That fits the
  IndexMap bucket {hash, key, value} of IndexMap<User, Vec<ExtraAgent>>. The inner loop also steps
  0x38 bytes: the 56-byte ExtraAgent of RE-001-node115-l1shared-low-extra-agent-map.
- It calls the ExtraAgent struct-map writers 0x2896dc0 (771 B, buffer serializer) five times and
  0x2896be0 (474 B, outer serializer) three times, the tuple key elements 0x2297f40 and 0x22962a0
  (357 B each), array length 0x25e7940 (713 B) and 0x25e7c10 (291 B), and the compound ends
  0x227e1b0, 0x227e2e0, 0x22999e0 and 0x22997f0. 0x415c1d0 is the same code in the ABCI copy.

## Method (inferences that the build confirms)

[harness/](harness/) extends the MIT ExtraAgent harness of RE-001-node115-l1shared-low-extra-agent-map.
mod xt in [harness/l1/src/main.rs](harness/l1/src/main.rs) declares

    pub struct AgentTracker {
        user_to_extra_agents: IndexMap<User, Vec<ExtraAgent>>,  // serde(with = indexmap::map::serde_seq)
        agent_to_user: IndexMap<User, User>,                    // same
        address_to_nonce_set: IndexMap<User, Vec<u64>>,         // same; the value type is a stand-in
    }

serialized with rmp_serde::to_vec_named. Each setting below was needed. Scratch builds during the
search showed items 1 to 3 (they are not repeated in offline.log); the committed controls show 4 and 5.

1. rmp 0.8.14, not 0.8.15: only 0.8.14 gives the 713-byte write_array_len of 0x25e7940.
2. User is a transparent serde newtype over H160 (as found in RE-010-node115-action-address-elements):
   rmp-serde's OnlyBytes probe then rejects the key before hex formatting, which gives the
   357-byte element 0x2297f40.
3. The Time newtype helper needs a runtime name for the to_vec_named serializer and for the
   Vec<u8> buffer serializer (DynTime and anchors()); otherwise the two ExtraAgent instances are
   12 bytes shorter (759 and 462 instead of 771 and 474).
4. The agent_to_user and address_to_nonce_set fields give the tuple element and compound-end
   helpers further callers, so they stay out of line as in #115 (control no-sibling).
5. verify.py copies src/node-runtime/vendor/rmp-serde-1.3.0 and adds inline(always) to
   UnknownLengthCompound::from (HINT). Without it the collector differs in the order of the loads
   that copy the serializer config around the 128-byte buffer allocation (control no-hint).
   The hint is a build device of the same kind RE-009-i3923-abci-agent-user-sequence uses, not a
   claim about the node's rmp-serde source. It shifts later rmp-serde line numbers, which changes
   panic Location data only, not these code bytes.

Toolchain: rustc 1.95.0, release opt-level 3, overflow checks, ThinLTO, 16 codegen units for the
harness crate, CARGO_INCREMENTAL=0, -C save-temps, tikv-jemallocator 0.6.0. serde 1.0.228, rmp 0.8.14,
rmp-serde 1.3.0 and chrono 0.4.38 come from the repository's vendor directories; indexmap 2.7.1,
hashbrown 0.15.5 and equivalent come from crates.io (fetch once, then the build runs offline).

## Reproduce

    p=research/work-items/RE-002-i3929-rmp-agent-tracker-extra-agents
    (cd $p && sha256sum -c MANIFEST.sha256)
    python3 $p/verify.py
    python3 $p/verify.py --build work/agent-tracker/a
    python3 $p/verify.py --build work/agent-tracker/no-hint --control no-hint
    python3 $p/verify.py --build work/agent-tracker/no-sibling --control no-sibling

Without arguments verify.py replays records.json and bodies.bin (no compiler). --build searches
every #115 FDE that no other packet covers (automatic copy entries excepted) and accepts a compiled
rmp-serde or serde_core body only on the whole extent. --register adds the windows and archives
replaced copy entries as prior_candidate. [offline.log](offline.log) is the raw output of two
independent builds, both controls and the replay.

## Comparison

records.json keeps every relocation field (kind, offset, addend) and its referent. Over the three
functions 7,270 of 7,649 bytes are raw-equal; the rest lie in relocation fields. The replay rejects
a flipped byte outside relocations (9 of 9), a start shifted by one byte (3 of 3) and a dropped
relocation (3 of 3).

## Limits and next step

- The build also compiles a 1,270-byte agent_to_user collector, but --build does not accept it at
  0x2263f50 (exchange copy), so that differing-callee copy entry stays. 0x4152840 (ABCI copy) is
  already registered by RE-009-i3923-abci-agent-user-sequence.
- The address_to_nonce_set value (Vec<u64>) is a stand-in; its collector matches nothing.
- Unwind records, call targets, data and the other AgentTracker fields stay open. Next:
  user_to_pending_agent_removals (0x2202890, 3,872 B) with the same harness.
