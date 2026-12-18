RE-007-node115-dex-registry-name-rules
======================================

Issue 3920. Linux x86-64 node 115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. The captured node was not executed.

One dex-registry function matches outside its relocation fields: the check of a new perp DEX short name.

| FDE | function | component | bytes | raw-equal | relocation bytes |
| --- | --- | --- | --- | --- | --- |
| 0x446ab10..0x446ad57 | perp DEX short-name rule | dex-registry | 583 | 471 | 112 |

Observations
------------
- The function returns one byte: 0 when the name is not 2 to 4 bytes long, 1 when it contains one of 14 reserved
  names, 2 when a character lies outside a..z, 3 otherwise (Ok of a three-variant error enum).
- The reserved names are tested in this order: nyse, cme, hl, hyp, hkex, lse, krx, sgx, cboe, ice, usd, eth, btc,
  sol. verify.py compares every string literal of the probe with the bytes the target operand points at.
- All 14 calls land on 0x43cd5b0, the str::contains searcher of core (2,437 bytes, same size as in the probe).
- It is called through the GOT slot 0x64e5fe8 from the perp DEX registration handler 0x4469de0 (texts "too many perp
  DEXs", "duplicate perp DEX name", "Collateral asset not supported") and from three action-dispatch venue name
  handlers (0x2668210, 0x59f6fa0, 0x59f7180) and three more action-dispatch functions. The registration handler
  makes this dex-registry code; owners.tsv lists it as unknown.

Source shape
------------
- The lowercase test is name.chars().all(|c| c.is_ascii_lowercase()); name.chars().any(|c| c < 'a' || c > 'z')
  gives the same bytes in exploratory builds that are not in the log. The control below is a for loop.
- The reserved names are a loop over an array. Written as 14 chained contains calls the call before the character
  test counts as cold and the character loop is not inlined (exploratory, not in the log).
- company_contains gives str::contains a second caller so that it stays out of line, as in the node. That and
  inline(never) on the checked function are build devices, not claims about the node's source.

Negative control
----------------
--cfg for_loop writes the character test as a for loop. It compiles to 579 bytes, drops the end-of-string check
after a four-byte character and does not qualify (offline.log).

Limits
------
- The function name, the enum name and the error texts are ours; the node has no symbol for this function. The
  messages that the registration handler shows for each variant are not reconstructed here.
- Relocation fields are masked; their targets are checked in records.json (operands).

Reproduce from this directory:

    python3 verify.py            committed bodies, operands, single-byte controls
    python3 verify.py --rebuild  also compiles probe/ (rustc 1.95.0) and runs the negative control
