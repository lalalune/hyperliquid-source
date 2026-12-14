# RE-010 · disableDex and its effect on stake

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which halted keys permit a disable, and does it reset the stake clock?
The change adds `Exchange::disable_dex` in `src/exchange/src/halt.rs`
and two stateful regressions in `src/exchange/tests/stake_gate.rs`. The
[existing writer packet](../RE-007-node115-hip3-disabled-state-writer/)
identifies the producer and serializer statically. This packet adds a
Rust implementation, an offline comparison through the actual dispatcher,
a second request on the same registry, the subsequent stake counts and a
full compiled match of the key lookup.

## Dispatcher and stake

The serializer at 0x28c25c0 maps 0x5fbdf4[14] to 0x28c281b and takes
the ten-byte name at 0x5fef2d. Index 14 in the dispatcher 0x2c47660
uses three separate tables.

| Table | Target | Observed operation |
| --- | --- | --- |
| 0x60a7a8 | 0x2c47994 | Limit the short name to 100 bytes and resolve through 0x446af70 |
| 0x60a800 | 0x2c4830d | Set permission to 19 and enter 0x2c4834f |
| 0x60a848 | 0x2c489a8 | Check the name again, resolve through 0x446b070 and use the returned row |

The common permission path checks a nonzero HIP-3 disabled byte before
the 20-byte owner comparison and the delegate lookup at 0x469e170.
It returns 0x178 for any disabled HIP-3 state and 0xf4 for Main or an
unauthorized caller. The registry's general setter accepts a requested
state and an override and has no market check. The exchange uses the
observed order shared with [haltTrading](../RE-010-node115-exchange-halt/)
and [setPerpAnnotation](../RE-010-node115-exchange-annotation/).

At 0x2c49c40 the returned 0x510-byte row supplies the universe length at
+0x10, PDI at +0x50 and halted set at +0x4c8. The loop from 0x2c49c5e
checks every ordinal in order, including repeated coin names. It performs
checked multiplication by 10,000 followed by checked addition of the ordinal.
A missing key returns 0xf0 and the 46 bytes at 0x60e2d0,
`all assets must be halted before disabling dex`. An empty universe skips
the arithmetic. The caller supplies the effective address and the registry
is stable during the two lookups. Only index zero of 0x60a968 is then
reachable. At 0x2c4b080 the one-byte write at +0x468 changes the state
to UserDisabled. The Rust method returns success for outer tag 0x0e.

The replay checks the surrounding row bytes and halted tree for writes.
All 78 successful transitions refused a second call with 0x178. Without
resetting the registry, it invokes category zero of the selector at
0x2c58c70 with the deployer address and both override flags. For a new
UserDisabled row the count is 1 at deployment plus 183 days, 0 a
nanosecond later and 0 for either instant with override. The settlement
time is 183 days later than deployment. The [count packet](../RE-010-node115-exchange-hip3-count/)
covers the calendar helper and index cases separately.

## Lookup identity

At 0x2c49c8d the direct call targets 0x243ca40..0x243cabb.
The [tree analysis](../RE-001-node115-tree-key-search/) shows that
equality returns node+0x64 for every key in that node. A zero-sized
value explains this observation. [lookup.rs](lookup.rs) takes the
function address of Rust 1.95.0 alloc BTreeMap::get with PerpAsset keys
and unit values. Two independent object builds produced the same
[123 bytes](rebuilt.hex) as the complete target FDE. The comparison
has no masks, relocations or unequal bytes. Each of 123 single-byte
changes failed the [comparison](bindings.json). A preliminary wrapper
around get reversed the two loads at +8 and +12. Taking the generic
function's address preserves their order.

This result identifies a compatible instantiation. It cannot establish
the original key type or distinguish the map underlying a set from a
standalone map. The exchange uses BTreeSet membership. The dependency
entry in `research/byte-windows.json` is under rust-alloc in foundation
with the corresponding aggregate counts in `tests/test_node115_catalogue.py`
and `tests/test_first_party_byte_census_115.py`. It adds zero first-party
bytes. The dispatcher remains unqualified.

## Offline reproduction

With the locked dependencies cached and Rust 1.95.0 installed, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-disable/verify.py
(cd research/work-items/RE-010-node115-exchange-disable && sha256sum -c MANIFEST.sha256)
```

[Records](records.json) bind 13 FDEs including the static writer.
The decoder uses the halt packet's synthetic memory, allocator, diagnostic
and comparison contracts. Only [rebuilt Rust](compare.rs) runs as a program.
Raw streams regenerate under `work/exchange115/disable/`. See the
[validation log](validation.txt) for local commands and output.

- 557 inputs with two layout choices gave 1,114 comparisons and zero
  differences. 476 descended into child nodes. Cases include a null root,
  an empty leaf, separator hits, missing keys at every ordinal, extra
  keys, empty names, case changes, UTF-8, wrong permissions and wrong keys.
- Outcomes were 78 successes, 588 missing halted keys, 48 disabled refusals,
  72 permission refusals, 192 unknown names, 128 length errors and 8
  arithmetic panics. The last group uses synthetic inconsistent PDI values
  and compares the diagnostic boundary to a Rust IndexOverflow error.
  The 1,106 normal comparisons include 6,636 post-action counts.
- Thirteen independent one-byte changes altered the replay output.
  Initial and repeated status, message, state and counts are compared.

The scope excludes the outer caller selection, validator and migration
writers, changing the registry between lookups, malformed node pointers,
allocator failure, general unwinding and durable persistence.
