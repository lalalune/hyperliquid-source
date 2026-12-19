# RE-012 #11361 · userRateLimit reads the words of the rate budget 0x2b91990

- Component ID: info-api / hl-node HTTP server (request 21 `userRateLimit`)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `e25ee6a27d` (origin/main)
- Claim status: observation (anchors, the RE-015 interpreted replies), inference (that the
  closure's 32-byte output is the arm-22 payload, from the w20 table and the equal layout;
  the meaning of record +0x08/+0x28 and the unit of the total)
- Scope included: the timed closure `0x2a3bf20` of request 21 from its call of `0x2b91990`
  to its output, and the result words of `0x2b91990`. Excluded: the request arm and future,
  the bodies of `0x2a8a600` and `0x2a8b0a0`, and where the account record words +0x08 and
  +0x28 are written.

The ELF was read as data; nothing was executed.

## Question

[RE-004-node115-open-order-cap](../RE-004-node115-open-order-cap/README.md) rebuilt
`0x2b91990` in Rust (`node115_fees::open_order_cap::rate_budget`) and called its field names
inferred, not recovered. The info-api writer for the arm-22 reply exists, but hl-node does
not answer `userRateLimit`. What does each reply field read?

## Evidence

[`observations.txt`](observations.txt) is the output of [`verify.py`](verify.py): every
anchor with its bytes and both FDE extents.

1. The closure `0x2a3bf20` (the timed closure of request 21 in the
   [w20 table](../RE-001-i11361-w20-info-request-evidence/table.md)) keeps its output pointer
   (`0x2a3bf31`). It calls `0x2b91990` with exchange (state +0xb00) and the user, on both of its
   paths (`0x2a3c067`, `0x2a3c243`). Its output is:
   - +0x00: result +0x00 as u64 converted to f64, divided by 100.0 (`0x459498`)
     (`0x2a3c0a7`, `0x2a3c4d4`, `0x2a3c465`);
   - +0x08 and +0x10: result +0x08 and +0x10 (`0x2a3c473`);
   - +0x18: result +0x18 (`0x2a3c480`).
2. `0x2b91990` stores (`0x2b91d0e`..`0x2b91d19`):
   - +0x00: total = DEX sum + user fold `0x2a8b0a0`;
   - +0x08: saturating `record+0x08 - record+0x28`, where the record comes from
     `0x2a8a600` (`0x2b91aec`, `0x2b91af0`, `0x2b91cfa`);
   - +0x10: `10000 + total / 100`; the multiply by 0x28f5c28f5c28f5c3 equals `// 100`, checked
     on 9 edge values;
   - +0x18: saturating `record+0x28 - record+0x08` (`0x2b91cf3`).
3. The interpreted arm-22 replies of
   [RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md)
   (`replies.tsv`, three rows) write the 32-byte payload `[f64, u64, u64, u64]` as `cumVlm`,
   `nRequestsUsed`, `nRequestsCap`, `nRequestsSurplus`, in that order.

## Result

| reply field | value |
|---|---|
| `cumVlm` | total / 100, as f64 |
| `nRequestsUsed` | max(record+0x08 - record+0x28, 0) |
| `nRequestsCap` | 10000 + total / 100, integer |
| `nRequestsSurplus` | max(record+0x28 - record+0x08, 0) |

Inference from the key names: record +0x08 counts the requests used, and +0x28 is the request weight held in reserve.
`nRequestsUsed` is the amount by which the count exceeds the reserve, and `nRequestsSurplus` is the reverse.
`rate_budget` calls these words `filled` and `cancelled` and its results `over` and `under`.
Its arithmetic agrees with the target, but the names do not: `over` is `nRequestsUsed` and
`under` is `nRequestsSurplus`. The fees crate is left unchanged here. Also inferred: the total is the
volume in units of 0.01 USD, so `cumVlm` is in USD and the cap gains one request per USD.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, from the repository root:

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/observations.txt" -
```

## Limits and next step

- No hl-node change. hl-node has no per-user request count or reserved weight, so it cannot
  answer `userRateLimit` from its state yet; returning zeros would be a made-up reply.
- Next: find the writers of account record +0x08 (counted per action) and +0x28
  (`reserveRequestWeight`), add those counters to hl-node, then serve the reply with the
  info-api writer.
- No progress gate is requested.
