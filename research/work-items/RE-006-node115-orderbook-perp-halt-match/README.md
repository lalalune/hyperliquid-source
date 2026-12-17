# RE-006: what do node #115 `0x54c9c70` and `0x54ca190` do, and do they rebuild exactly?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ a148491c7f`
- Claim status: observation (byte comparison) for the two windows; names and field meanings are
  inferences from layouts and call order. No gate is requested.
- Scope: the two complete FDEs below. Excluded: their callers and callees.

## Result

**2 windows / 2,594 B, complete FDEs, 0 non-relocation differences, 2,201 / 2,594 B raw-equal.**
First-party, rustc 1.95.0, ThinLTO, one codegen unit per module.

| Target FDE | Size | Dex metadata / chain byte / dex books | Book / second-object / flush callee | Direct callers |
|---|---:|---|---|---|
| `0x54c9c70` | 1,297 | `+0x1330` / `+0x170a` / `+0x4630` | `0x58fa8c0` / `0x5a17150` / `0x593b2f0` | `0x50d3530`, `0x5397b50`, `0x54cf830` |
| `0x54ca190` | 1,297 | `+0x7c0` / `+0xb9a` / `+0x3ac0` | `0x58fa2a0` / `0x5a164d0` / `0x593a7a0` | `0x50d3f40`, `0x538cd30`, `0x54cf5d0` |

## Recovered semantics

`f(&mut exchange, asset)`, with dex `asset / 10_000`. The working name is "halt perp asset".

1. Look up the 0x510-byte metadata of the dex. If its `BTreeSet<usize>` at `+0x4c8` already holds the
   asset, force a static `LazyLock` and return.
2. Insert the asset into that set (`0x51d4920`).
3. Look up the 0x200-byte book set of the dex and book `asset % 10_000`. With one shared event vector,
   call the book callee, then the callee for the object at book set `+0x188`, then flush the events
   under the dex.
4. Force the `LazyLock`.
5. Look up the metadata again and get a vector of 0x278-byte items for the asset through the GOT slot
   `0x64e7990`. Take the 32-byte hash from `0x421dc00`, or zeros when the exchange has no current
   context. Pass metadata, items, the hash as origin tag 1, `None`, the constant `0x30003` and a new
   event vector to `0x5b02270`, then flush that vector.
6. Force the `LazyLock`.

A missing dex panics with error tag 0x156; a missing book panics on `Option::unwrap`. The asset is added
to the set before the book lookup, so that panic happens after the set has changed.

## What the source shape had to get right

- The already-present case returns early with its own `LazyLock` force. One shared force at the end gives
  the same instructions but another frame layout: the duplicate is merged only after slots are ordered.
- Step 5 is a separate function inlined into this one. Written in place it lacks one cleanup-abort pad.
- The first event vector stays in scope across step 5, so the two vectors do not share a slot.
- The `+0x188` object is borrowed before the book lookup.

## Limitations

- Callees are placeholders. Call targets and other relocation fields are masked, not proven.
- What the `LazyLock` holds, the item type of step 5 and the constant `0x30003` are not established.
- That the set means "halted" is inferred from the cancel-then-settle order, not from a string.
- Static analysis only. The node binary was not executed.

## Commands

```sh
N=research/work-items/RE-006-node115-orderbook-perp-halt-match
python3 $N/census.py --verify --rebuild
python3 -m unittest tests.test_orderbook_perp_halt_match_115 -v
(cd $N && sha256sum -c MANIFEST.sha256)
```
