# RE-001 #18076 | Which repeated names reuse a value bucket?

Node-runtime CLI, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b75504380a8721501ba9717eea9bd2c2185e211f. Linked ELF VAs.

## Reproduce

Python 3.12.3, Capstone 5.0.7, readelf 2.42, repository root, offline.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/entry-probe
    mkdir -p work/i18076
    python3 -B "$p/check.py" >work/i18076/entry.log
    cmp "$p/entry.log" work/i18076/entry.log
    (cd "$p" && sha256sum -c manifest.sha256)

## Evidence

Previously after-value assumed the occupied result. entry.log records
the complete 419-byte entry FDE and value writer xrefs. 0x1666cdf
uses slot 0x64e1de8. The callee hashes the incoming pair through
0x1665da0, compares the high seven bits in 16 lanes, and tests candidate
bits low first. The masked index selects control base minus 72 times
index. The length at -64 must match before bcmp via 0x64df9f8 reads
the key at -72. These are the fields written by 0x1666d91/96.
The candidate loop uses the flags from AND at 0x16689d5. Only after
exhausting candidates does an FF lane end the search. Otherwise the
masked probe advances by 16, then 32, then 48 and so on.

Equality at 0x16689cb returns the bucket end at result +8 and zero
at +0. The value caller takes 0x1666dde. A miss returns the input
name pointer instead, with possible reserve at 0x1668a78. Thus a tag
collision alone cannot make one option append to another's values.

## Implementation and comparison

Existing node115-vendor-16688e0 target digest confirmed, no masks.
No new Rust build or registration. A last-bit corruption breaks the
digest. Synthetic 64-slot projections use the two long spellings as
test bytes, independent of actual internal names and hash seeds.
For each spelling 64 starts times four tags exercise short and
same-length false candidates, deleted lanes, a second-group hit,
a wrong tag, early empty termination and a hit alongside an empty.

## Results and limitations

2048/2048 projected checks passed. No captured execution. Assumes a
valid table with mirrored control bytes, stable hash and non-null key.
No small-table, allocator or rehash proof. The local extensions in
the issue have no established registration on #115. No gate requested.
Next check whether index recording preserves this occupied bucket.
