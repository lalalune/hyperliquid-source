# RE-004 #3913: Owner evidence for the fees callees without a window

- Component: fees. Part of #3913. Follows section 1 of the [independent review](../RE-004-node115-fees-independent-review/README.md).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Claim status: instructions, Locations and caller lists are observations. The owner is an inference, with its strength given.
- Static analysis only. The node is read as data and never run. This packet matches no body, registers and moves no window and requests no gate.

## Question

The review names eight callees of fees functions that have no owner. Two more questions were open: who owns `0x297b000`
(reader of the `userFees` reply) with its own callees, and who owns the two "daily fee sweep" steps that main has under fees.

## Result

None of the eight belongs to fees. Of the other six, only the schedule conversion `0x2ed6590` does.

| Function | Bytes | Owner | Strength | Evidence |
| --- | ---: | --- | --- | --- |
| `0x4472010` | 2,946 | risk | proof | clearinghouse.rs:1545 is its own Location; all callers have Locations of the same file or of clearinghouse/cl_trait.rs. It calls the registered risk function 0x42040f0. |
| `0x4e386d0` | 2,193 | foundation (vendored-crates) | strong | rmp write_sint for a Vec writer: range tests at -0x20, -0x80, -0x8000 and -0x80000000, each followed by one marker byte (0xe0 family, 0xd0, 0xd1, 0xd2) and the big-endian value. Its 17 callers belong to nine components; the registered functions around it are rmp encoders. |
| `0x54df920` | 2,739 | exchange | lead | One collateral leg of a perp DEX: method of the state type Locus (type owner table: exchange). It reads the DEX vector at +0x7c8 (stride 0x510), the vault map at +0xa18 and the spot balances. Its Locations travel: clearinghouses.rs is inlined into functions of several components, so they prove no owner. |
| `0x54e03e0` | 2,776 | exchange | lead | The same leg for the larger state layout: DEX vector at +0x1338, vault map at +0x1588, spot balances at +0x80. |
| `0x58dd1e0` | 2,522 | exchange | strong | Row type ReserveAccumulator: the loop reads spot at +0x30, order_ntl at +0x38 and max_px at +0x40 of each 72-byte row and updates the average at +0 to +0x2c. The writer 0x58de5a0 (registered under exchange) writes the same fields under the keys spot, order_ntl, max_px and ema. The only caller is the begin-block step 0x54c6a10, which passes the reserve map at +0x4ba8 of its state. books.rs:19 and spot_meta.rs are accessors that are inlined elsewhere too. |
| `0x58ddbc0` | 2,522 | exchange | strong | Copy of 0x58dd1e0 for the other state layout. The only caller is the begin-block step 0x54c6c90, which passes the reserve map at +0x4038 of its state. |
| `0x593be40` | 3,206 | exchange | lead | Takes the vector of spot book events (0x2c8-byte rows) out of its first argument and applies each to the state in the second: fee pass 0x3c0e500 and settlement 0x3c10000 of the spot clearinghouse, then Recorders::record_spot. No first-party Location of its own; callers in exchange, orderbook, dex-registry and the begin-block step. |
| `0x593cad0` | 3,206 | exchange | lead | Copy of 0x593be40 for the other state layout. |
| `0x297b000` | 1,880 | info-api | strong | Reader behind the userFees reply. Its only caller is the info request 0x2a41e60, and it lies between functions with Locations of info_server/src/abci_state_info_handler.rs (0x297abc0 and 0x297cc60). It uses the fee tracker at +0x1348 but writes nothing. |
| `0x237c590` | 340 | info-api | strong | Collects the 15 daily rows of the userFees reply (32 bytes each); called by 0x297b000 only and calls the row closure. |
| `0x2c81080` | 2,880 | info-api | strong | The closure of 0x297b000 that makes one daily row, called only by the collecting loop 0x237c590. |
| `0x2ed6590` | 888 | fees | strong | Conversion of the fee tracker (vip rows, maker rows, staking rows, base rates, referral share) into the fee schedule of the replies. FeeTracker is a fees type, and the writers of the result (0x2ed6910 and the following functions) are registered under fees. The only caller is 0x297b000. The inventory of info-api (RE-015-node115-info-api-mapped-inventory) lists it too, by its caller. |
| `0x54c6a10` | 637 | exchange | strong | Runs only if the reserve map at +0x4ba8 of the state is not empty (length word at +0x4bc0). It moves the balance of the account 0xfe..fe above 1,000,000,000 units from every perp DEX to spot (0x54e03e0, leg 1), lets the liquidity step run, then gives the reserve map to 0x58dd1e0 and the resulting events to the spot event function. Every part serves the ReserveAccumulator rows, an exchange type. No fees Location, type or key. |
| `0x54c6c90` | 637 | exchange | strong | Runs only if the reserve map at +0x4038 of the state is not empty (length word at +0x4050). It moves the balance of the account 0xfe..fe above 1,000,000,000 units from every perp DEX to spot (0x54df920, leg 1), lets the liquidity step run, then gives the reserve map to 0x58ddbc0 and the resulting events to the spot event function. Every part serves the ReserveAccumulator rows, an exchange type. No fees Location, type or key. |

Strength: **proof** is a first-party Location of its own file. **strong** is positive evidence of the kind named in `basis` of
[owners.json](owners.json). **lead** means the evidence points there but does not exclude another owner.

What is new compared with [RE-004-node115-fees-binary-inventory](../RE-004-node115-fees-binary-inventory/README.md):

- `0x58dd1e0` and `0x58ddbc0` are listed there as orderbook because of their Location in `books.rs`. That Location is an inlined accessor. The rows they
  walk have the field offsets of `ReserveAccumulator`: the function updates an average price per row, cancels the open orders of
  the account 0xfe..fe in that book and places one buy order for `order_ntl` if the price is at most `max_px`.
- `0x54c6a10` and `0x54c6c90` are counted there under fees with the remark that the bucket guard and the address 0xfe..fe would
  decide it. The guard at +0x4bc0 (or +0x4050) is the length of the reserve map, 0x18 bytes after its start. The step exists for the reserve rows.
- `0x54df920` and `0x54e03e0` do the same work on two state layouts but do not have the same instructions (2,739 and 2,776 bytes). The other three pairs do.

## Limits

- No window is moved here. The owner of `0x54c6a10` and `0x54c6c90` in the registry stays fees until the fees and exchange sides agree.
- That the account 0xfe..fe collects fees is not shown here. If its income is fee income, the step still works on exchange rows.
- `0x54df920`, `0x54e03e0`, `0x593be40` and `0x593cad0` stay leads: their callers are mixed and no Location of their own names a module.
- The meaning of the order fields and of the account is read from the code. Names of types come from the writers' keys.

## Next step

Matched source for these functions is work of the owners named here. `0x4e386d0` needs a build of rmp 0.8 whose writer keeps
`write_u8` to `write_u64` as calls; `0x2ed6590` is 2 bytes and two spellings away in RE-012-info-staking-discount-tiers-115.

## Reproduce

Python 3 with capstone and numpy, from the repository root. [offline.log](offline.log) is the output of the second command.

```sh
python3 -B research/work-items/RE-004-i3913-fees-callee-owner-evidence/owners.py --check
python3 -B research/work-items/RE-004-i3913-fees-callee-owner-evidence/owners.py --check --controls
```

The script reads each fact again: extent, every first-party Location, the complete list of functions that refer to the address
(calls, jumps, address operands and GOT slots), the quoted instructions, and whether two layout copies have the same instructions
apart from numbers. A control changes one fact at a time and must be refused.
