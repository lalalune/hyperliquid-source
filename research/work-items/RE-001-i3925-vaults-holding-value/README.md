RE-001-i3925-vaults-holding-value: compiled match of 0x3694920
================================================================

Issue #3925 (vaults). Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Result
------

| Window | Bytes | Raw-equal | Outside relocation fields |
| --- | ---: | ---: | --- |
| `[0x3694920, 0x3694ba9)` holding value | 649 | 639 | 637 of 637 equal |

The window is the complete `.eh_frame` FDE and the post-ThinLTO `STT_FUNC` of equal length from the harness here,
built with rustc 1.95.0 (`rebuild.sh`, log in [offline.log](offline.log)). The 12 masked bytes are three fields:
two calls to `VecDeque::binary_search_by` (0x4556410, 0x455b7b0; both rebuilt functions are equal to the #115 bodies)
and the GOT slot of `__udivti3`. Their values in census.json are decoded from #115 and checked against the
destination each relocation names (`packet.py` `resolve`). `--verify` flips every one of the 637 unmasked bytes
of the target and checks that each change is rejected.

What the function does (observed in the disassembly, reproduced by the source)
----------------------------------------------------------------------------

`holding_value(held, token, round_up, prices) -> Result<u64, PriceError>`, `l1/src/vault/mod.rs` by its only caller:

- `prices` and `held` are the sorted-deque/B-tree maps of the batch-3 harness (`Map<u64, [u64; 22]>` and
  `Map<u64, [u64; 4]>`; elements of 0xb8 and 0x28 bytes, B-tree leaves of 11).
- A missing price row returns error 9; a missing holding returns `Ok(0)`.
- side = `!round_up`; price word 11 + 4·side, amount word 1 + 2·side.
- `amount * price` in u128 over 1e14 (`0x5af3107a4000`), `div_ceil` when `round_up`; above u64 is error 3; a zero
  amount with a non-zero quotient is error 2 (kept as the binary has it).

The only caller is `vault_amount` 0x44a9430 (registered by RE-007-node115-vaults-identity-batch-3, which had a stub
here). rebuild.sh also checks that this harness still gives the registered 895-byte `vault_amount` body.

Source shape that mattered (each step measured while searching; only the final build is in offline.log)
------------------------------------------------------------------------------------------------------

- The two map keys are temporaries (`get(&{ token })`): #115 stores the key to the same stack slot before each lookup.
- The price lookup is `let … else { return Err(E9) }` (with `ok_or(E9)?` or `match` the B-tree search branches flip).
- The holding lookup is `if let … else { Ok(0) }` (`let … else`, `match` or `map_or` merge the error tails differently).
- The quotient check is one `match` with a guard; the function's address is taken (`anchor`), so it returns the
  result pointer in RAX as #115 does.

Owner
-----

vaults: the owners table leads vaults by its single first-party caller; recorded as a decision in
RE-001-i3925-vaults-function-inventory (inference: the function is outside vault_amount only because it is not inlined).

packet.py is copied unchanged from RE-001-i3925-p01-tls-write.
