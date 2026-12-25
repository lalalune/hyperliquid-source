# RE-009 #3910 · Six shard routers and five route releases with their reconstructed callees

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses. The harness is compiled only, never run.

Question: these 11 registered storage windows have the code of #115, but the
[reference check](../RE-009-i3910-storage-reference-check/README.md) lists 45 fields that name something else, mostly
stand-ins for the line writer and for the database. Does one build with the reconstructed callees name what #115 names?

## Result

For four releases, yes: every reference is equal. For the other seven windows 8 fields stay open.

| Windows | Bytes each | Open before | Open now |
|---|---:|---:|---|
| 0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110 routers | 1,056 | 5 | 1: 0xdc, the table of key prefixes |
| 0x51b2d90, 0x5b0a510, 0x5b0d4b0, 0x5b27940 releases | 153 | 3, 5, 3, 3 | 0 |
| 0x2ddea30 release | 153 | 1 | 2: 0x3c and 0x70, the writer drop |

- 0xdc addresses a table of pointers. The strings behind it are compared entry by entry in the
  [pointer tables packet](../RE-009-node115-storage-4of4-dec24-pointer-tables/README.md); the class rules do not cover it.
- 0x2ddea30 calls the 163-byte drop of the daily writer (0x2df9c40), the other four a 360-byte copy with the line writer
  inlined (0x51c3960 or 0x5b1f1c0). This build has the 163-byte code too, but its release calls the long form. The
  earlier harness had 0x3c and 0x70 equal and the database release at 0x2c different; here 0x2c is equal. No single
  build has all three.
- 48 more fields address writable statics (`cell`); their content cannot be compared.

Classes and rules are those of the reference check: a callee is equal when its own code is equal outside its fields.
This goes one level deep. No window, credit or gate changes.

## Findings about #115

- **`flush` and `drop` of the line writer are not `#[inline]`.** The 360-byte drop calls the private `Liner::writer` in
  another crate directly. With `#[inline]` rustc calls it through the GOT, and the writer drop of the four equal
  releases becomes other code (`--controls`). `src/node115-base/src/liner.rs` has the attribute on both. It is left as it is, because other packets
  build from that file; `harness/base/src/liner.rs` is a copy without it.
- **`DailyLiner::open`** (0x1546700, 874 B) is a public function that is not inlined, around a private inlined
  constructor. That form gives its code here.
- **The missing shard panics at `db/src/db_hub.rs:51:18`.** rustc puts the column of an index at its bracket, so the
  lookup is written in a small getter of the hub file and not in the router.
- **The key prefix and the writer switches are probably in a large crate.** With these accessors in the `db` crate of the
  harness the router has the 1,056 B of #115; in a small crate of their own it had 1,059 B. This was tried, not recorded.

## Limits

- Order of the route: the router stores the pending rows first, the release drops them last. No single declaration
  that gives both was found, so the harness has two, `Route` and `Released`. The original type stays open.
- `codegen-units = 2` for the crate `release`, and the functions in the `users.rs` files, are devices of this harness.
  They choose what shares a unit and say nothing about the original source.
- The constructor and the drops that these windows call have the code of #115, but some of their own callees do not,
  among them `Utc::now` (264 B, #115 has 261), `RecordWriter::open` (263 B, 342) and `retry` (892 B, 895). They are
  outside this question.
- Element types of the pending rows are stand-ins; only their size shows. Names are inferred.
- This is a comparison with #115, not a blind placement.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-storage-4of4-dec24-linked-routes/verify.py --self-test
python3 -B research/work-items/RE-009-node115-storage-4of4-dec24-linked-routes/verify.py --controls --self-test
```

The second command needs rustc 1.95.0 and libclang 18. It builds the harness twice from the crates of this repository,
offline and with an empty `CARGO_HOME`, and once with the attribute. Output: [offline.log](offline.log).
