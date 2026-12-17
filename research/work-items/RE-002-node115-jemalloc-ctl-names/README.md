# RE-002: exact names for 112 identical jemalloc bodies

- Component: foundation as research allocation only; every window is tagged `native-libraries`. Issue #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation. No new windows and no byte credit. This corrects labels only.

## Problem

112 jemalloc windows (37,375 bytes) were labelled with one example name, such as `opt_abort_ctl (one of 21 identical
bodies)`. The bodies differ only in relocated fields, so the older census could not tell them apart. The windows already
cite [RE-002-node115-jemalloc-source-link](../RE-002-node115-jemalloc-source-link/README.md), whose full link places every
function and matches it raw-equal. That evidence has one symbol per address; the labels were never updated.

## Result

Every window now has the symbol from its cited evidence. The old example name was a different function in 84 of the 112.

A second source in the node confirms 85 of them. jemalloc keeps its control names in `ctl_named_node_t` arrays in
`.data.rel.ro`: a flag, a name pointer, a child count, a child pointer and a handler pointer. Walking these arrays
gives the dotted control name of each handler. [ctl-tree.tsv](ctl-tree.tsv) lists all 395 handlers that the source link
also places, and every name agrees. Pairing each handler with the next entry instead leaves one agreement.

Two C names are abbreviated in jemalloc itself, in `src/ctl.c` of the same crate version:
`prof_time_resolution` uses `opt_prof_time_res` (line 480) and `lg_sample` uses `lg_prof_sample` (line 596).

The other 27 windows are not control handlers. Their names rest on the source link alone.

## Reproduce

```sh
python3 research/work-items/RE-002-node115-jemalloc-ctl-names/names.py verify
```

This needs only committed files; output is in [offline.log](offline.log). `build` and `apply` made the one-time change.
The node is never executed.

## Limits

- Comparison is by the last part of the control name, because C handlers omit the path for some groups. It does not prove
  the path of handlers that share a last part, such as `nrequests`.
- 68 other native windows still say "one of N identical bodies" (secp256k1, RocksDB, blst, zstd and two jemalloc rows).
  Their cited evidence has not been checked here.
