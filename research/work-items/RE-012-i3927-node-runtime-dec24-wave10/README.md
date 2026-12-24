# RE-012 #3927, dec24 wave 10: the firewall comparison in `firewall_ips.rs` (1 FDE, 1,262 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE, and the unwind record
  is equal.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `check` | `0x4d56d10` | 1,262 | node-runtime, first-party | compare allow list and validator addresses, send an alert |

## Relation to earlier work

`RE-012-i3927-firewall-gossip-quorum-emulation-115` established what this function does by static emulation. This packet
adds the matching Rust source. The address collects, `difference`, `retain` step, lower bound and drop glue that it
calls were matched by other packets; here they are referents, not credited again.

## Observed

- First-party: the alert's source location is `node/src/firewall_ips.rs:63:13`.
- The function returns early for four values of the host byte at +0x48 of the static configuration (1, 2, 16, 18).
- It collects the allowed addresses, then the addresses of a validator record that a callee (`0x5b2aa70`) returns for
  `Some(user)`. That record is 104 bytes: a map of 24-byte rows, two B-tree sets and 24 bytes without drop glue.
- An address missing from the allow list stays only when the lookup `0x4d56a00` gives `Some(false)`.
- The alert needs a non-empty first difference, or more than six addresses in the second, and an open rate limiter.

## What the match says about the source

- The unwind table drops the validator set when dropping the record unwinds. So the record is a temporary of the `let`
  that builds the set, not a local of an inner block.
- The slot of `Some(user)` is reused by the row iterator, so that option ends earlier than the record. An inlined
  wrapper around the callee gives both properties; without it the frame layout differs.
- Collecting the allowed addresses in an inlined method of its own is needed for the register assignment of the second
  iterator.

## Inferred, not established

- All type, method and argument names are ours, apart from the two names in the alert text. So are the host names.
- The third argument is modelled as a pointer to `u64`; the callee reads far beyond that. Settings of the alert call
  are modelled by their stored bytes only (a zero word, a zero `u32` and two zero bytes).
- Sixteen codegen units are a build condition, not a finding about the original build.

## Open lead, no byte credit

`0x4d56a00` (781 B) is the lookup used above. Reading: for a private address, take the public one from a static list of
pairs; look up both addresses; the first result wins. A `find_map` over the list reproduces the first 0x87 bytes. In
#115 both lookups run before the choice, and each reads the row after ring and tree have joined; the models so far
split that read (best 811 B, about 54% equal instructions).

## Checks

`verify.py` checks the target digest, that the window is one complete FDE, equality outside relocation fields, that each
direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address
of `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed
body. The unwind verdict is in [offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside
the relocation fields plus six structural corruptions.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave10/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave10_115
