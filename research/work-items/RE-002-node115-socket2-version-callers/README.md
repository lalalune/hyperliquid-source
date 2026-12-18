# RE-002: assign the two socket2 keepalive helpers to socket2 0.5.7 and 0.4.10 by their callers

- Component: transport (dependency `socket2`). Label correction only: no new window, no byte credit, no gate change.
- Target: Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Issues: #3929, #11390. Follows the open question of `RE-002-node115-public-rust-dependency-recovery`.

## Question

The two registered 227-byte windows `node115-socket2-keepalive-5c68520` and `node115-socket2-keepalive-5c68610` are
`socket2::sys::set_tcp_keepalive`. Their compiled bodies are the same for socket2 0.4.10 and 0.5.7, so the earlier
packet labelled both "0.4.10 and 0.5.7 release candidates". Which release does each belong to?

## Result

| Window | Release | Only call site | Caller | socket2 panic location in the caller |
| --- | --- | --- | --- | --- |
| `0x5c68520` | 0.5.7 | `0x2e6bff2` | `0x2e6ba40` (registered as hyper 0.14.29 `AddrIncoming`) | `socket2-0.5.7/src/sockref.rs:89` |
| `0x5c68610` | 0.4.10 | `0x2e7dc70` | `0x2e7db50` (uncompared, 3,232 bytes) | `socket2-0.4.10/src/socket.rs:105` |

`0x2e7db50` also references `z_forks/hyper-fork/src/client/connect/http.rs` lines 648, 681, 687 and 693, so it is the
client connector of the forked hyper, with socket2 0.4.10 inlined. It is hyper-fork code, not socket2.

## Evidence

- Observation: the binary holds exactly two socket2 source paths, one per release. Exactly two functions reference a panic
  `Location` record that points at one of them (`names.py verify` lists them). Each of those functions references only one release.
- Observation: each helper has exactly one direct call site, and that site lies in the function that references the matching release.
- Inference: a crate calls its own `sys::set_tcp_keepalive`, so the release of the inlined caller code is the release of the helper.
  Not decided here: any socket2 code inlined without a panic location.

## Socket2 inventory (caller- and data-backed)

Out-of-line socket2 functions: the two helpers above (454 bytes, both already registered). Inlined socket2 code: inside the two callers,
owned by hyper 0.14.29 (`0x2e6ba40`, registered) and hyper-fork (`0x2e7db50`, uncompared). No other function references a socket2 panic location.

## Replay

```sh
p=research/work-items/RE-002-node115-socket2-version-callers
python3 $p/names.py verify
python3 tests/test_node115_socket2_version_callers.py
```

[offline.log](offline.log) holds the outputs. `names.py apply` wrote the two labels into `research/byte-windows/dep-other.json`.
Extents, bytes, sources and tags of the windows do not change.
