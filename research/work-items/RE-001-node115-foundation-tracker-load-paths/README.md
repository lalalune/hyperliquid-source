# RE-001 #3906: the firewall_ips FileModTimeTracker loader 0x2c7f100 matches a compiled source

- Component: foundation (base/src/file_mod_time_tracker.rs, FileModTimeTracker::<T>::load with a fixed path).
- Target: Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and offline compilation only.
- Result: the 595-byte FDE 0x2c7f100..0x2c7f353 is equal to one compiled body outside the compiler relocation fields
  (1 window, 595 B, 504 B raw-equal, 2 literal operands equal, 5 of 5 negative controls rejected). The value type
  FirewallIps and its reader are layout stand-ins; only the loader body is credited. No gate changes.
- Update 2026-12-25: 0x2c7e9d0 and 0x57d27d0 are now matched by RE-001-node115-foundation-tracker-reload-ring, and their
  windows use that packet. The next point describes the earlier candidate.
- Unmatched same-extent candidates (were registered as such, not raw-equal): reload_if_changed::<FirewallIps> at
  0x2c7e9d0 and its same-shape copy 0x57d27d0 (1207 B each). The compiled body (candidate.bin, 1176 B) has the same
  instruction sequence (275 of 277 mnemonics in order; 204 instructions equal with registers) but different register
  choice and two fewer spill slots (frame 0xd8 vs 0xe8). Root of the difference: the target keeps the ring buffer
  capacity of the old value in a register across the element frees of the inlined value drop and reuses it for the
  buffer free; ours reloads it from self.value.
- Not matched: the sibling loader 0x2c7ee90 (613 B, node_config.json) built from the same harness (loaders::node_config)
  is not equal; it is not registered.

## Observations (node #115)

- 0x2c7f100 has four direct callers in other units (0x2ae6f9b, 0x2af08a7, 0x2cb279b, 0x2cbbeb3); 0x2c7ee90 also four
  (offline.log).
- It formats {cham_dir}{}/file_mod_time_tracker/firewall_ips.json from STATIC_CONFIG.cham_dir (GOT to 0x64f06c0, Once
  forced), reads the value through read_from_file 0x26a3cb0 (deserialize_newtype_struct "FirewallIps", registered by
  another packet), takes the modification time 0x15027d0, and on error drops the 32-byte value through 0x2ca96e0.

## Source

- harness/ and base/ are a copy of the RE-001 tracker-load-or-default / crit-msg-trackers harness. Added:
  base/src/node_files.rs (stand-in NodeConfig and FirewallIps, a 32-byte ring-or-tree enum with Tracked NAME
  "firewall_ips") and in harness/src/main.rs the module loaders with node_config() and firewall_ips(), both
  inline(never) and track_caller, called from other functions so that they stay external.
- Configuration units16 of packet.json (codegen-units 16), rustc 1.95.0, engine of RE-012-node115-state-encoders.

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-paths/rebuild.py            replay + controls
    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-paths/rebuild.py --build DIR --callees

    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-paths/candidate.py --build DIR   (after the build)
    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-paths/candidate.py               compare

Tried for the candidate, no match: formatting path instead of self.path in the reload error message (changes every
reload instance, so rejected). Tried for 0x2c7ee90: the path from a helper (inlined or not, local or in base, generic
TrackedPath), a local TrackedPath, a PathBuf round trip: all 589 B or an outlined load; -Zinline-mir=no (diagnostic) 617 B.

offline.log holds the fresh build of 2026-12-24 and the replay.
