# RE-007 #3916 · The second copy of #115's MessagePack reader of `Clearinghouse` (`0x4b04cf0`)

- Component ID: risk (Clearinghouse state). Follow-up to
  [clearinghouse-defaults](../RE-007-i3916-clearinghouse-defaults-115/)
  (merged PR #19080), which names this copy and leaves it out.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `2e1984a09e` (main of 2026-12-25).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  No source is offered for either reader and no byte window is registered;
  nothing in `src/` changes.
- Scope included: the function `0x4b04cf0..0x4b0a05b` (21,355 bytes)
  compared with `0x1beb080..0x1bf03eb`, and run with the writer
  `0x4481380` on what it returns. 315 functions entered through it that the
  earlier packets do not list (467,163 bytes; listed with their ends in
  `verify.py`). Excluded: the callers of either reader, source for either.
  The binary was parsed and interpreted, never executed.

## Why this function

`research/catalogue/byte-coverage.json` at the reference commit has no
window that touches either reader. Counted there: of the 879 functions
the model of the first reader enters (the reader included), four have no
window at all: the reader, the writer `0x4481380`, `0x4483bb0` and
`0x4509520`. All 315 functions listed here have one. The second reader is
the same size as the first and was not run by any packet.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| clearinghouse-defaults, [-elements](../RE-007-i3916-clearinghouse-elements-115/), [-collection-order](../RE-007-i3916-clearinghouse-collection-order-115/), [-collection-sizes](../RE-007-i3916-clearinghouse-collection-sizes-115/) | 697 inputs through the first reader, with their outcomes committed | the same inputs through the second reader |
| [exchange-owned-inventory](../RE-010-i3919-exchange-owned-inventory/) (rule 18) | both readers are unregistered; they are called by the risk window `node115-clearinghouse-visitor-2680850` and its copy `0x58c4080`; the `UserStates` readers `0x1929ae0` and `0x4b21510` are called only from them | not repeated; the callers are not run here |
| the byte catalogue | windows on the functions the two readers call, among them "`any_inner` for the PerpMeta visitor" at `0x1c3a7f0` and "second image" at `0x4be2cc0` | which function of the first reader's callees stands where in the second's |
| [perp-meta-rmp-decoders](../RE-004-node115-perp-meta-rmp-decoders/) | `0x4be2cc0` matched from source as `any_inner` for the `PerpMeta` visitor, "second #115 image"; `0x1c3a7f0` (10,745 bytes) is "another inlining image" that its build does not match | that the first reader calls `0x1c3a7f0` exactly where the second calls `0x4be2cc0` |
| [dex-registry-batch9-callees](../RE-007-node115-dex-registry-batch9-callees/), [i3920-step2-a](../RE-007-node115-i3920-step2-a/) | "the first copy" and a second: `0x4956f90` (`MainOrHip3`) calls the `any_inner` `0x49ce8a0` (2,126 bytes) where the first copy calls `0x1ab1a90` (2,310) | the same pair found from the two readers |
| [user-states-round-trip](../RE-007-i3916-user-states-round-trip-115/), clearinghouse-elements | the model of the reads of the thread-local hasher keys | four more sites of the two known forms, and one function that returns the address of the keys |

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-clearinghouse-second-reader-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-clearinghouse-second-reader-115/offline.log -
python3 tests/test_clearinghouse_second_reader_115.py
```

Needs Python 3; no network. About two minutes for the verifier, three
for the test.

## Method

1. Side by side. Both functions are decoded from their first byte with
   `tools/x86_115.py`. At every offset the operation and the length must
   agree, and the bytes must agree outside the 4-byte field of a call or
   jump that leaves the function or of an operand relative to the
   instruction. Each such field is resolved to an address in both, and a
   first address must always go with the same second address.
2. Run. The harness of the earlier packets is entered at `0x4b04cf0`
   in place of `0x1beb080`. Each packet's own `target()` produces its
   lines, which must equal that packet's committed `vectors.tsv` (for
   collection-sizes without the last column, the number of functions
   entered).
3. The four mutations of clearinghouse-defaults that lie inside the first
   reader are made at the same offset in the second.

## What #115 has

| Measure | Result |
|---|---|
| Length | 21,355 bytes each |
| Instructions | 3,860, the same operation and length at every offset |
| Equal bytes | 20,091 of 21,355; every other byte is in a relative field |
| Calls and jumps out of the function with another field | 169 |
| Operands relative to the instruction | 82 name the same address in both; the others name 31 pairs of addresses |
| Functions called | 47 pairs, one to one |
| of those, the same length | 44 |
| another length | 2: `0x1ab1a90` (2,310) with `0x49ce8a0` (2,126); `0x1c3a7f0` (10,745) with `0x4be2cc0` (10,845) |
| the same entry of the linkage table | 1 (`0x63f0a50`) |

The operands that name another address in the second reader, by what
they name (each pair is in `offline.log` and `records.json`):

| Pairs | What |
|---|---|
| 4 | jump tables: every entry goes to the same offset in its own function (225, 18, 225 and 20 entries; the end of the last is taken as the first entry that leaves the function or differs) |
| 20 | read-only bytes: 18 with the first 64 bytes equal, 2 with 9 and 7 (two names, followed by other bytes) |
| 6 | tables of addresses, one relocated word each: 4 hold the same address, 2 another |
| 1 | functions taken by address: `0x24a7c50` and `0x5616320`, 19 bytes each |

Calls through a slot: all 39 sites name the same slot in both readers
(8 slots), so those callees are shared. The 47 direct callees are not:
each has its own counterpart, apart from the unwinder's entry. Both
pairs of another length are `any_inner` of rmp-serde, which the packets
above call two inlining images.

So the second reader is the first with its directly called functions
replaced one for one, the same jump tables, and the same functions behind
slots.

| Inputs | Through the second reader |
|---|---|
| clearinghouse-defaults, 252 | every line as committed for the first |
| clearinghouse-elements, 257 | every line as committed for the first |
| clearinghouse-collection-order, 80 | every line as committed for the first |
| clearinghouse-collection-sizes, 108 | every line as committed for the first (without the count of functions) |

A line holds the input, the outcome (refusal text or read), the SHA-256
of the bytes written with names, and the result of reading them again.
So on these 697 inputs the second reader refuses with the same texts,
builds a value the writer writes to the same bytes, and reads those
again, as the first does.

Mutations at the same offsets:

| Second reader | First reader | Found with | Result |
|---|---|---|---|
| `0x4b066c7` | `0x1beca57` | `without meta` | as recorded for the first |
| `0x4b07ee1` | `0x1bee271` | `without moh` | both runs stop, in different ways: here a read at a poisoned address, there a call outside the listed functions |
| `0x4b0797a` | `0x1bedd0a` | `without usdc_ntl_scale` | as recorded for the first |
| `0x4b05f8a` | `0x1bec31a` | `twice znfn` | as recorded for the first |

## Limits

- The equality is on 697 inputs. Paths none of them takes may differ in
  the functions called, two pairs of which are not the same length; those
  functions are not compared with each other here.
- "Same length" for 44 pairs of callees is a length, not a comparison of
  their bytes or behaviour.
- Read-only bytes are compared for 64 bytes, not for the length the code
  uses, which is not worked out. The two tables of addresses that differ
  are not followed.
- Why #115 has two copies, and which caller uses which, is not
  established here. Neither caller is run.
- The reads of the thread-local hasher keys are modelled, not run: the
  keys are given, counted up where the code counts them, and for the
  function that returns their address a block is given back in which a
  later count is not carried to the next read. Other keys give the same
  outcomes on the sample of 9 inputs.
- The count of functions entered differs between the readers and is not
  compared.
- `verify.py` loads the verifiers of 18 earlier packets; `records.json`
  holds their SHA-256 (`depends`). `tools/x86_115.py` is not pinned.
- No Rust comparison in this packet. No progress gate is requested.

Next question: the two pairs of callees of other length, side by side.
