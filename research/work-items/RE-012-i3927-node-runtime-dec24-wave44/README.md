# RE-012 #3927, dec24 wave 44: reason to reject a gossip peer (1 FDE, 2,082 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a628d0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source locations in `node/src/connections.rs`).

Parts of this function were described before, without a code match:
[RE-012-node115-connection-limits](../RE-012-node115-connection-limits/) (reason codes and limits),
[RE-001-node115-connection-gossip-reload-lock](../RE-001-node115-connection-gossip-reload-lock/) (the reload under a lock) and
[RE-012-node115-gossip-reload-callers](../RE-012-node115-gossip-reload-callers/) (its two callers).

## Observed

The function returns one byte: 0, 1, 2, or 3 for no reason. Its arguments are the connection table, an IPv4 address, a flag and a policy.

1. Unless the first policy byte is set, the firewall list is refreshed and asked for the address. If the address is not in it and
   the table's byte at +0x18 is not 2, the sentry list is refreshed and asked too. If that fails as well, the result is 1.
2. The gossip configuration is either a watched file behind a lock or a fixed value. A watched file is reloaded if it changed.
   Each later access to it reports the error of the last load, if there is one.
3. The peer limit is `n_gossip_peers`, clipped to 8..=100 with a message, or 8 if it is unset.
4. If fewer peers are connected than the limit, not counting the addresses of a set in the configuration, or if the address is in
   that set, there is no reason. Otherwise the result is 0.
5. With no reason and the flag set, one request is charged to the address in the rate buckets (limit 1). An excess gives 2.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The lock scopes take the name as text and build the tagged name inside | order of the lock address and the name stores |
| Both `..._maybe_update` names are written out, not shared in a variable | the second one is copied from the first, which stays alive to the end |
| `reason` is a variable that the sentry check sets, followed by `or_else` for the peer limit | the exit with 1 has its own block |
| The peer limit returns early below the limit | two separate releases of the read lock |
| The limit is declared before the read lock is taken, and assigned in both arms | it stays in memory, with no extra block at the lock |
| The time is taken in the rate buckets and passed by value to the bucket guard | its slot overlaps the message arguments |

Each of these was compared with other forms, which did not give the target's code.

## Inferred, not established

- All names except those in the texts and source paths, and the meaning of the policy byte, of the byte at +0x18 and of the flag.
- The first variant of the name type is the only one seen. The harness has a second one so that the tag is a separate word.
- The callees are stand-ins and are not credited here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, seventeen known callees, seven source locations with
their paths, seven texts and the two thresholds. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires
the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.
