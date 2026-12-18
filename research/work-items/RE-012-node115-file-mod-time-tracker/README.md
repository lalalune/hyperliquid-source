# RE-012: file reload of five configuration files in node 115 (FileModTimeTracker and read_from_file)

- Component: foundation (node115-base code, on the transport list), issue 3911. Target: Linux x86-64 node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- 10 complete functions, 8,180 bytes (7,384 raw-equal), match outside the relocation fields of the compiler and
  their literals agree. 5 of them, 3,802 bytes (3,426 raw-equal), are newly registered. The other five were
  registered first: 0x57d2c90 by fp-node-runtime.json, and 0x50dc030, 0x26a3270, 0x50db930 and 0x26a3930 by
  abci-p01.json. packet.json withholds them; they stay in the replay.
- Static analysis and compilation only. The captured binary is never run.

| Address | Bytes | Function | T |
| --- | ---: | --- | --- |
| 0x50dce20 | 789 | read_from_file::<T> | LatencyJail |
| 0x50dbcb0 | 892 | read_from_file::<T> | GossipConfig |
| 0x50dc030, 0x26a3270 (withheld) | 919 | read_from_file::<T> | ValidatorConfig |
| 0x50db930, 0x26a3930 (withheld) | 896 | read_from_file::<T> | IpOverrides |
| 0x57d37c0 | 632 | FileModTimeTracker::<T>::reload_if_changed | LatencyJail |
| 0x57d2f80 | 795 | FileModTimeTracker::<T>::reload_if_changed | GossipConfig |
| 0x57d3500 | 694 | FileModTimeTracker::<T>::reload_if_changed | ValidatorConfig |
| 0x57d2c90 (withheld) | 748 | FileModTimeTracker::<T>::reload_if_changed | IpOverrides |

## Observations

- Each refresh calls its reader directly: 0x57d37c0 calls 0x50dce20, 0x57d3500 calls 0x50dc030, 0x57d2f80 calls
  0x50dbcb0 and 0x57d2c90 calls 0x50db930. 0x26a3270 and 0x26a3930 are second copies of two readers in another unit;
  0x26a3270 is called from 0x2c7ee90.
- The reader inlines the extension test and calls OsStr::eq_ignore_ascii_case out of line (0x159fca0). With a
  separate is_rmp function, which stays out of line, each reader is 150 to 180 bytes shorter. The node keeps the
  comparison out of line because other code uses it; base/src/u.rs adds two such users.
- The JSON reader state has one word more than plain serde_json: the raw_value feature (raw_buffering_start_index).
  Without it every reader differs by one store.
- The refresh code only matches with the tracker in file_mod_time_tracker.rs and the reader in u.rs, which are
  separate units, as the node file names suggest.
- The refreshes refer twice to a static, 24 bytes into a data object (the cached arguments cell of build_mode).
  packet.json sets offset_data, so the engine accepts such references; they are masked and recorded, not checked.
- The JSON visitor 0x5260b00 used by 0x50db930 has exactly the fields enabled and ip_to_override_index, and the
  value is a 5-word struct whose map is dropped as an L1Map (VecDeque of 16-byte rows or BTreeMap). The rmp reader
  calls any_inner with false, the deserialize_seq path of L1Map. base/src/l1_map.rs and prealloc.rs are copied from
  RE-005-i3912-l1map-rmp-visitors.
- The JSON visitor 0x52633c0 used by 0x50dc030 is "struct ValidatorConfig" with keys and sentry_ips. The visitor
  0x5261d90 used by 0x50dbcb0 names root_node_ips and try_new_peers. The visitor 0x5265790 used by 0x50dce20 names
  latency, jail and dry_run fields.

## Inferences and limits

- Except for IpOverrides, the field types in harness/src/main.rs are stand-ins that give the same layout, drop code
  and calls. They are not established. LatencyJail and GossipConfig are my names.
- The decoders of the stand-in types are compiled differently from the node. offline.log lists each callee with both
  sizes; 3 to 7 per record differ: the rmp and serde_json decoders, anyhow::Error::msg, std::fs::read and
  read_to_string, chrono Utc::now, and the boundary.rs stand-ins expand, is_file, report and Cadence::tick.
- 0x57d2c90 is labelled "Delay schedule tracked file reload" in fp-node-runtime.json. Its reader decodes the
  enabled and ip_to_override_index struct above; this packet does not change that entry.
- boundary.rs stands in for callees of other crates: only their call boundary matters.
- Unwind tables are not compared, and no gate changes.

## Reproduce

    python3 -B rebuild.py              replay the stored bodies and reject five altered copies
    python3 -B rebuild.py --callees    list the callees
    python3 -B rebuild.py --build DIR  compile (rustc 1.95.0, vendored crates) and compare

rebuild.py uses engine.py of RE-012-node115-state-encoders. offline.log is the output of these commands.
