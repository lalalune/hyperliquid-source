# RE-012 #3921 Account-scoped group words through candidate output

Info API, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 64ccc401f0443dcc9fb93198c82cc79d96c8add7. Independent MIT
src/node115-position-integer/cached_response.rs joins group_cache.rs
to lookup_response.rs. Previously the caller supplied the group word
on every row. Now one constructor return covers every live tag-zero
position of a group within one response.

## Reproduce

From repository root on Linux x86-64. Only synthetic Rust drivers run.

    p=research/work-items/RE-012-position-integer-115/cached-response
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/cached_response.rs "$p/driver.rs"

Uses ../group-writeback/check.py temporary rustc builds (base map
edition 2024, remaining rlibs edition 2021). Versions, source and input
hashes, readelf records and focused objdump in offline.log. No Cargo
changes. Deliberate mutations can trigger unused variable warnings.
The replay first requires exact ../lookup-response/offline.log including
previous negative results and its own snapshot replay.

## Evidence

ELF VAs, text offsets subtract 4096. In the 0x2b91f90 frame
0x2b92062 saves the RSI address from R14 at +0x90. Immediately
after selecting the timestamp, 0x2b920a5 initializes four words
[0,8,0,0] at +0x10. At 0x2b92240 the descriptor, pointer to those
words, owner and saved address occupy +0x120 through +0x138.
Subtracting the argument base +0xd8 gives +0x48 for the descriptor.

0x2371009 takes this +0x48 pointer and 0x2371086 passes a reference
to it in RSI. After the first retained row 0x23711eb copies the
iterator including +0x50 (cache pointer) into the second frame at
+0xa0. At 0x237123b the descriptor is now at +0x98. Its address
is stored at +0xc0 and passed by reference at 0x23712dc. Thus both
loops address the same map even across a split input or tree cursor.
After returning the vector and summary fields, 0x2b9245f reads the
original +0x10 header for cleanup, including a 16-byte stride on
the nonempty ring path. The cache does not persist across responses.

At 0x2c7fdc9 the grouped descriptor selects offset eight. The address
comes from offset 24. See ../group-writeback for the conditional
constructor and entry write. RBP from 0x2c8002b is stored at +0x110
via R15 at 0x2c7fee7, loaded into R8 at 0x2c7ff2b and carried to
the candidate call through slot 0x64e7f28. Direct selection skips
the cache. A grouped miss precedes even an invalid group bound.

## Comparison and limits

The independent Python expectation uses the prior response fixtures,
counts eligible rows, and recomputes candidate bits via the sibling
linear scan oracle with four constructor words. Moving a final active
key by 10000 leaves the summary index unchanged but forces a new
constructor call before GroupBounds in 63 cases. Both builds pass
1665/1665 including ten numeric lanes, time, capacity, selected row
fields, candidate bits, ordered stops and constructor traces. All
seven mutations diverge. Per-row reset differs in 502 cases and
zeroing the resolved contribution differs in 522.

Valid stable snapshots, supplied initial account, returning diagnostics
and successful allocation assumed. The later helper is pure supplied
data. The constructor receives the address, group and flag, with
state captured by the caller. Its financial calculation is unresolved.
No native execution, ABI, normalization, placement or gate claim.
Next follow the optional R8 account at 0x2b91fb5 through lookup
and fallback before the three summary passes.
