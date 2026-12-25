# The budget checks of `/evm` and `eth_getLogs` in #115 allow every request

- Work item / component: RE-012, issue #11361, `node`.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Question: [RE-011-i3922-get-logs-limits](../RE-011-i3922-get-logs-limits/README.md) left open what the charge
  `0x2502740` counts and when a client's budget is spent.
  [RE-012-i11361-evm-request-limits](../RE-012-i11361-evm-request-limits/README.md) served `0x29c15b0` as "always
  allowed" without showing it.
- Acceptance criterion: a request is answered from state, or refused exactly as #115 refuses it.

## Observations

`verify.py` reads the ELF as data and never executes it.

- **The check before a call of `/evm`, `0x29c15b0`, returns 0.** It locks and unlocks a mutex and samples the time
  (`0x2a35070`). Its only `ret` (`0x29c1dbc`) follows `xor eax, eax` (`0x29c1da9`), and no jump lands between them. So
  the error branch after the call (`0x2e3d3ad`) is never taken.
- **The charge of `eth_getLogs` for a range of 10 blocks or more, `0x2502740`, returns 0 too.** It passes the client, a
  pointer to the units and the place to `0x29b30c0`, which uses the same mutex function. Its only `ret` (`0x29b38cc`)
  follows `xor eax, eax` (`0x29b38b9`). One unit and 2^64-1 units are allowed alike, and the error after the call
  (`0x2a2d8fc`) is never taken.

There is no budget and no refill to reconstruct. The permit for long ranges is another limit, and it stays.

## Implementation

`hl-node` refuses neither request for a budget, which is right. The comment at the charge in
[http_server.rs](../../../src/hl-node/src/http_server.rs) said that the budget was not reconstructed; it now gives the
reason. The limit of `/info` is not part of this packet; #19466 treats it.

## Checks

`python3 -B verify.py` prints `observations.txt` and rejects three one-byte changes to the target.

## Limitations

- The clock and the sampler are served. The path with lock tracking (`+0x20` set) is not interpreted; the reading of
  the single `ret` covers it.
- No byte window and no progress gate.
