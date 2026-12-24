# RE-012 #3927, dec24 wave 19: constructors of the profiled read/write lock (8 FDEs, 11,098 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: one generic lock with two constructors. Every byte outside the relocation fields is equal over each complete
  `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal` for seven and `padding` (four trailing no-ops) for
  `0x25055d0`.

| FDE | Bytes | Form | Value bytes | Name given by the caller |
| --- | ---: | --- | ---: | --- |
| `0x2504af0` | 1,346 | `new` | 0x18 | `info_handler_small_vault_summaries` |
| `0x2504590` | 1,374 | `new` | 0x28 | `node_nv_stream_greeting_src` |
| `0x2504010` | 1,402 | `new` | 0x38 | `server_node_tcp_senders` |
| `0x25055d0` | 1,432 | `new` | 0x40 | `info_handler_user_role_cache` |
| `0x2503a40` | 1,486 | `new` | 0x68 | `firewall_ips`, `check_reachability_firewall_ips` |
| `0x2505040` | 1,409 | `new` | 0x80 | `node_startup_validator_config` |
| `0x567c260` | 1,367 | `with_limits` | 0x40 | `node_artifact` |
| `0x567bd50` | 1,282 | `with_limits` | 0x470 | `fast_abci_engine` |

## Observed

- Names and locations come from the direct callers. The locations of the `new` form are `node/src/hl_node.rs:375:24`,
  `node/src/startup.rs:76:37` and `98:41`, `node/src/consensus/server.rs:83:40`, `node/src/node.rs:150:22` and
  `info_server/src/abci_state_info_handler.rs:822:24` and `823:36`. The callers of the `with_limits` form are
  `0x4ec71b0` and `0x5a6bfb0`.
- Both forms copy the name twice, read the global timing byte between the copies, call the lock identity constructor
  `0x154c700`, and call the observer factory `0x47721f0` once with 1 (read) and once with 0 (write).
- Offsets: optional word +0, name +0x10, optional 0x100-byte stamp +0x28 (empty tag 1,000,000,000 at +0x128),
  identity +0x130, observers +0x158 and +0x400, lock word +0x6a8, value +0x6b0, timing byte after the value.
  `RE-012-node115-vault-summaries-cache-writers` read the same offsets from `0x2504af0`.
- `with_limits` receives two optional limit maps by pointer and clones both for the first factory call. `new` starts
  from two empty ones and still contains the clone and drop paths.

## Method

- One struct literal with its calls written in place gives `with_limits`. The order of the fields matters: `lock, name,
  timing, held, id, read, write, last` was the only one of the five declaration orders tried in that form that matches.
- `new` is the same literal with empty limits, whose finished lock is then passed by value to one more inlined call.
  Without that call the 0x18-byte instance is 1,313 bytes instead of 1,346.

## Inferred, not established

- Field and type names, and what the by-value step of `new` is. In the harness it is a trait method that returns its
  argument.
- The values are stand-ins with two fields to drop. They fix the size and that the drop is a call.
- The bodies of the factory, the identity constructor and the drops are not compared here.
- Sixteen codegen units are a build condition. At 6, 8 and 12 the sizes are the same; at 3 and 4 they are not. Edition
  2021 gives the same sizes as 2024.

## Not matched

`0x25034f0` (1,347 B, `info_handler_outcome_meta_cache`) is `new` for a counted pointer. The best model has 1,380 bytes
and differs in one spilled register and in the cleanup of the value. No window is claimed for it.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
48 structural corruptions.
