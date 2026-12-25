# RE-002-i11389-remaining-owners: owner evidence for the 550 functions left on the vendored-crates lead list

Refs 11389. No windows are registered or changed by this packet.

## What was measured

remaining.tsv is the output of part-todo.py for /home/user/parts/vendored-crates-lead.tsv at main 7989384408:
550 of the 7,085 allocated functions (1,185,816 bytes) are still uncompared. The allocation is by address proximity.
owners.py reads only artifacts/node/115/hl-node, the registry shards and RE-001-node115-function-owners/owners.tsv.gz,
and writes owners.tsv with, per function:

- crate_locations: crates named by panic Locations (paths containing /z_vendor/; pointers resolved through R_X86_64_RELATIVE);
- first_party_locations: Location paths starting l1/, base/ or node/;
- direct_callers and caller_owners: E8/E9 rel32 sites into the start, with the component of the registered window that holds
  each site (or uncompared:<owners.tsv owner>);
- data_refs (RELATIVE addends equal to the start, i.e. vtable and fn-pointer slots) and lea_refs (RIP-relative LEA to the start).

Observed classes (offline.log has the command and the full output):

| class | functions | bytes |
| --- | ---: | ---: |
| crate-location (crate Locations only) | 234 | 634,452 |
| callers-only (no Location, at least one direct caller) | 225 | 293,815 |
| first-party-location (l1/base/node Locations only) | 54 | 162,030 |
| mixed-location | 8 | 37,781 |
| address-taken-only (no Location, no direct call; vtable/fn-pointer or LEA) | 29 | 57,738 |

## Inferences (not proven by this packet)

- The 54 first-party-location functions (162,030 B) are most likely not dependency code: they are first-party functions or
  first-party closures inlined into a generic. Most common Location files: l1/src/qtys/mod.rs (19), dex_registry/clearinghouses.rs (9),
  spot_meta.rs (7), qtys/impl_wei.rs (7), base/src/l1_map/entry.rs (7). They should be compared and registered under the component
  that owns the Location file, not under vendored-crates, even though they sit on vendored part lists.
- crate-location rows with a serde_json or rmp-serde Location (60 + 58 functions, 372,761 B) are serde monomorphizations; the
  type they decode or encode decides the owner (the two largest, 0x3efb050 and 0x1d7f620, about 77 KB each, have one caller
  each, inside exchange windows).
- callers-only rows take the owner of their callers as a lead only.

## Unknowns

- No type was recovered here; the owner of a serde monomorphization needs its type.
- caller_owners depends on the registry at the time of the run; --check compares every other column.

## Review of registered dependency windows (owner check)

review_registered.py scans every registered node115 window with dependency vendored-crates (58,954 distinct extents
of 16 bytes or more at main f100f1d419) for first-party Locations. Observed: 4 windows have one (review.tsv), and all 4
also carry a crate Location: tokio raw::poll of base/src/shell.rs and base/src/fu.rs tasks (0x2b1d460, 0x2b27960,
0x2b2b3f0) and a futures-util Unfold stream over base/src/lu.rs (0x2cf08b0). All 4 are already registered under
component foundation with the dependency tag, which fits generic crate code with an inlined first-party future.
No registered vendored-crates window has only first-party Locations, so this check finds no wrong owner. Windows with
no Location at all are not checked by this method.

## revm instruction tables (address-taken-only rows)

12 of the 29 address-taken-only functions are pointed at only from one of three 256-slot runs of RELATIVE pointers:
0x6441210, 0x6441f00 and 0x649eea0. These are revm-interpreter instruction tables: the slot index is the opcode (slot 0xfd of
the first two points at the registered REVERT window 0x29996d0; unassigned opcodes share one handler). optables.py writes
optables.tsv (table, opcode, name, handler, which other tables share the handler, registered window). The first two tables
share every handler except 13 host-dependent opcodes (BALANCE, EXTCODESIZE, EXTCODECOPY, EXTCODEHASH, BLOCKHASH,
SELFBALANCE, SLOAD, SSTORE, CALL, CALLCODE, DELEGATECALL, STATICCALL, SELFDESTRUCT), which fits two instantiations over different host or context types; the third table is a separate copy. Observed at main
f100f1d419: 70 distinct assigned-opcode handlers are uncompared (41,063 B), 20 of them (26,055 B) on the vendored lead list;
the others are on other lists. The lead-list rows identified this way: 0xf1 CALL 0x299a8f0/0x299b050, 0xf2 CALLCODE
0x299aca0/0x299a1d0, 0xf4 DELEGATECALL 0x299a580/0x2999b00, 0xfa STATICCALL 0x299b400/0x2999e70, 0x54 SLOAD
0x2993ff0/0x2993bd0, 0x40 BLOCKHASH 0x2995350, 0x0a EXP 0x546a690 (third table). Which host type each table uses is not
recovered here.

**Users of each table (hosts.py, hosts.tsv).** Observation: each table is loaded by exactly one RIP-relative lea.

| Table | Loaded in | Direct callers of that function | SLOAD handler calls (GOT slot -> target) |
| --- | --- | --- | --- |
| 0x6441210 | 0x2962aa0 (19,117 B, revm lead) | 0x2a05ac0, 0x2a07040, 0x2a098b0 | 0x64e6d90 -> 0x4e33680 |
| 0x6441f00 | 0x29a1290 (19,770 B, revm lead) | 0x29a9e60, 0x29aa110 | 0x64e6d98 -> 0x433bcf0 |
| 0x649eea0 | 0x4f00f10 (991 B) | 0x547e630 | 0x64e6d98 -> 0x433bcf0 |

So the revm leads 0x2962aa0 and 0x29a1290 are interpreter run loops with the instruction table inlined, one per table.
Tables 2 and 3 reach the same SLOAD journal function (0x433bcf0), so they share a context and database type and differ in the
interpreter instantiation (no handler in common). Table 1 reaches another one (0x4e33680). Inference from the callee trees in
offline.log: 0x4e33680 first probes a foldhash/hashbrown map (a cache layer) before the database path through 0x3d48970, and
0x433bcf0 goes to the database path directly (RocksDB reads, rmp-serde decoding, base64). Wrong owners in owners.tsv.gz (leads,
no window): 0x2a07040 and 0x2a098b0 are labelled sysroot:alloc from one alloc Location, but they call the table-1 run loop and
reference revm-bytecode's eip7702.rs message `Eip7702 is not 23 bytes long`, so they hold inlined revm code. The part lists put
them next to evm-rpc handlers (evm_rpc.rs:454), which makes table 1 the RPC-side EVM. That last step is a lead, not proof.

## Reproduce

    python3 -B owners.py --check
    python3 -B review_registered.py   (registry-dependent; output at f100f1d419 is in offline.log)
    python3 -B optables.py --check
    python3 -B hosts.py --check
    sha256sum -c MANIFEST.sha256
