# RE-012: the transport function list, decided from the binary (issue 3911)

- Component: `transport`. No gate changes; the identity gate stays false. Part of #3911.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: which functions of #115 are transport, without taking the registry as the answer?
- Reason: the [independent review of the fees gate](../RE-004-node115-fees-independent-review/README.md) found functions of a
  component that a count derived from the registry could not see. The older transport total had the same weakness.
- No function was matched, no registry row was changed.

## After the owner moves

[RE-001-node115-four-list-owner-moves](../RE-001-node115-four-list-owner-moves/README.md) moved the registry rows of this list to their owners.
The tables and the offline log of this packet are recomputed after it: **238 functions**, 238 raw-equal, 0 equal outside relocation fields
(compare states of that day). Ten closures went to foundation by ruling, and `0x2b698f0` and `0x480c6f0` are registered under transport.
The sections below describe the first version of the list; where they say that rows still carry an old owner, that is done.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| Counted as transport | **248** | 150,540 |
| of these raw-equal | 241 | |
| equal outside relocation fields | 6 | |
| without any window | 1 | |

The older count was 245, with 85 raw-equal and 160 equal outside relocation fields in `research/progress.json`. The larger raw-equal
number is what the registry holds now; this packet did not produce it. Raw-equal is the registry's compare state, with the rules of
`tools/byte_progress.py`; it does not say how operands were produced.

Three functions are new in the list:

| Start | Bytes | Compare | Why it is transport |
| --- | ---: | --- | --- |
| `0x2b698f0` | 497 | raw-equal | holds the Location net_utils/src/tcp/tcp_stream.rs:45. Registered to transport with the tag vendored-crates; its sibling `0x5ab3a50` is counted |
| `0x480c6f0` | 124 | equal outside fields | names "struct AlertConfig"; its only caller `0x4bd33e0` is counted. Registered as foundation, vendored-crates |
| `0x4783530` | 3 | no window | `xor eax, eax; ret`. Only the counted `0x4784130` refers to it (at +843, stored as a function pointer). That it is a closure is inferred |

The owner or tag of the first two rows should be corrected in the registry. That is proposed here, not done.

## Still to match, largest first ([to_match.tsv](to_match.tsv))

`0x4784130` (1,559 bytes), `0x1505980`, `0x17409d0`, `0x4773ef0`, `0x50df4c0` (198 each), `0x480c6f0` (124), `0x4783530` (3).
`0x1505980`, `0x17409d0` and `0x50df4c0` are doubtful as transport (below); settle their owner first.

`0x4f152a0` (2,613 bytes) is not transport but foundation (Locations base/src/lock_id.rs:73, 98, 108). The counted `0x4e47900` calls
it and it has no window, so transport still depends on it.

## How each counted function was decided

`basis` in [transport.tsv](transport.tsv), strongest first:

| Basis | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| location | 31 | 49,586 | a panic Location of net_utils/src, and none of another crate outside utility files |
| text | 10 | 17,191 | names a type or literal of net_utils that nothing else uses |
| unit | 60 | 31,901 | inside one of two address runs in which every first-party Location is of net_utils or base |
| inside | 10 | 5,086 | every path up the call graph ends in the three classes above |
| linked | 46 | 28,648 | a caller holds an inlined net_utils Location, or it is joined by a call to the classes above |
| twin | 16 | 4,053 | same bytes outside operand fields as one of the above |
| kept | 62 | 12,076 | the binary does not show the crate and nothing disproves transport: the owner on main stays |
| doubtful | 13 | 1,999 | evidence points to another component; counted until a landed packet moves the owner |

The first four classes are observations about the binary. That address runs belong to one crate is an inference; the check only proves
which Locations occur in them. `linked` and `twin` are weaker: they show a connection, not a crate. `kept` is not evidence.

Doubtful functions:

- `0x15041b0`, `0x1504280`, `0x1505980`, `0x17409d0`, `0x26a4020`, `0x26a40c0`, `0x26a4140`, `0x422eac0`, `0x422ecc0`, `0x50df4c0`: failure
  closures of the generic file reader or writer of base. None has a transport caller. They look like foundation code. Moving them would
  take ten functions, three of them not raw-equal, off the total.
- `0x2a8e070`, `0x5a2f3f0`: pass "struct NodeGossipPriorityConfig"; every reader above them ends in node/src/connections.rs or
  node/src/hl_node.rs. They look like node-runtime.
- `0x53caf10`: writes signed_actions, broadcaster and broadcaster_nonce; the only path up is the consensus block writer `0x4d6d5c0`.

Kept, open question: 21 `NodeIp` functions and 13 formatters or writers of `TcpGreeting` and its fields. The two runs contain neither
name, so the crate that defines these types is not shown. A Location inside a method of the type, or a build of the crate that places
them, would decide it.

## What is not counted

[transport.tsv](transport.tsv) lists 1,794 functions: every candidate of the rules, every row registered to transport, and every function without a
window that touches a counted one. `decision` names the owner. No row is `undecided`, but not all decisions are equally strong:

- 1,066 are library code: tagged as such in the registry, plus one drop function decided here (`0x5641e30`).
- 305 of these are rows registered to transport with a library tag (71,098 bytes; 84 are not raw-equal). They are mostly compiler drop
  glue and generic code over net_utils types. The registry tags such code as library for every component, so it is not counted. About twenty
  similar drop functions are counted because their rows have no tag. Whoever counts glue as first-party gets a larger total.
- Functions registered to another component keep that owner. Fourteen of them meet a strong rule for transport (tier `own`), for example
  because they name `NodeIp`. Three were moved or placed by an earlier packet: `0x5649680`, which holds net_utils/src/rw_lock.rs:110 (abci),
  `0x154ce40` (foundation) and `0x4fc4e60` (node-runtime).
- Functions without a window are given to the component their own Locations name (basis `location`), or by hand (basis `reviewed`, reason in
  [review.tsv](review.tsv)).
- 35 have no Location and are placed only by their nearest users (basis `users`). This is an inference. 29 of the
  92 unregistered functions, 26 of these 35 among them, are readers under the profiled lock of net_utils/src/rw_lock.rs (they call `0x4771f70`), compiled for the info server, the
  EVM server, consensus and the node. The registry gives their registered siblings to the component that reads, and this list does the same.

All 62 functions that hold a net_utils Location are in the table: 31 counted, 30 that also hold a Location of node or l1 because net_utils code was
inlined into them, and `0x5649680`.

## Files and commands

| File | Content |
| --- | --- |
| [transport.tsv](transport.tsv) | extent, decision, counted, basis, evidence, rule tier, registry owner and tag, window, compare state |
| [to_match.tsv](to_match.tsv), [summary.json](summary.json) | derived from the table |
| [review.tsv](review.tsv), [anchors.tsv](anchors.tsv) | decisions made by hand, with the reason; functions whose job an earlier packet shows |
| [neighbours.tsv](neighbours.tsv) | owners of further functions that a decision looked at, so the check does not depend on today's registry |
| [scan.py](scan.py), [features.py](features.py), [rules.py](rules.py), [spec.py](spec.py) | decoder, call graph and candidate rules; they never open the registry |
| [decide.py](decide.py), [check.py](check.py) | decisions and checks |

```sh
python3 -B research/work-items/RE-012-i3911-transport-binary-inventory/decide.py --check   # needs capstone, about 1 GB of memory, one minute
python3 -B -m unittest tests.test_transport_binary_inventory_115 tests.test_transport_function_inventory_115
```

[offline.log](offline.log) is the output of `--check`. It compares the 135,313 function extents with a second .eh_frame reader, recomputes all decisions,
verifies the statements above and runs seven corruption controls (missing Location, missing review line, changed owner, changed call edges,
changed size, missing row, missing recorded owner).

## Limits

- Calls through registers and vtables are not followed, except pointer slots that a function names. "Only caller" means only direct
  call, jump or address reference.
- Functions without an .eh_frame record are not seen.
- The owner of a registered function is taken from the registry for `kept` rows and for rows of other components.
- The older packet [RE-012-node115-transport-function-inventory](../RE-012-node115-transport-function-inventory/README.md) derives its total from the registry. A job
  that refreshes registry-derived counts must not write that total to `research/progress.json` again; two tests fail if it does.
