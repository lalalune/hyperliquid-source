# RE-010 #3924 — lookup behind both cancellation visitors

Component action-dispatch on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0f933f3570a46683d38de528529b91ea72c2d24e. New source MIT,
Rust 1.95.0 sysroot MIT OR Apache-2.0. Static and offline tests only.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 Linux x86-64. Use assertions enabled. Default Cargo test profile
and checked-in lock. Comparison uses standalone optimized objects, no link.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/market-user-lookup
s=src/action-dispatch
mkdir -p work/dispatch-lookup
for x in a b; do
    rustc --edition 2021 --crate-type lib --emit=obj -O "$s/src/accounts/market_users.rs" -o work/dispatch-lookup/$x.o
done
python3 "$p/../market-visitors/replay.py" | diff -u "$p/../market-visitors/trace.txt" -
python3 "$p/replay.py" work/dispatch-lookup/{a,b}.o | diff -u "$p/trace.txt" -
cargo test --offline --locked --manifest-path "$s/Cargo.toml" --test market_users --test market_visitors --test scheduled_expiry
sha256sum -c "$p/MANIFEST.sha256"
```

## Observations and reconstruction

Before this change market events stopped at their index, user and reason.
The previous replay binds calls from 0x22f20b6/0x22f2109 and
0x22f21f7/0x22f224b. trace.txt gives the raw prefixes of their callees
[0x23e33b0,0x23e3526) and [0x23e3680,0x23e381f), ELF VAs, with full FDE
ends checked separately. Both select tree lookup when negating the word
at market+0xe8 overflows. A null root misses. The tree compares 20 bytes
through the memcmp slot, advances keys at node+0x3d0 by 20, values at
node+8 by 88, and descends via +0x4b0 on unequal keys if height remains.

Both other paths call 0x24c6ea0 from 0x23e34ce and 0x23e37b4 with
market+0xe8 and the user. Both skip on AL bit zero set or RDX >= length.
On success the returned logical index plus head wraps by one capacity,
then byte offset 112 * physical index + 24 selects the value.
This joins the existing foundation search comparison to both dispatch
callers. The 88 opaque bytes are a representation inferred from the two
strides. Their contents and actual alignment requirements remain open.

src/action-dispatch/src/accounts.rs connects Visit::market_user to
accounts/market_users.rs. Supply the same book used for traversal,
strictly sorted unique deque keys or an equivalent tree. The Rust tree
models lookup by key only. Out-of-book synthetic events return None.
tests/market_users.rs checks layout and 96 successive states against
256 byte keys each in both representations, including a split 32/32
deque, misses, and both visitors. tests.log keeps the three suite results.

## Comparison and limitations

Both builds produce identical search symbols and relocation lists.
Metrics {"fde_bytes":455,"raw_equal":435,"outside_mask_equal":435,"outside_mask_total":435,"verified_slots":5,"rejected_mutations":8}.
All five GOTPCREL fields are four bytes with addend -4, offsets
68,224,266,365,408. Each target displacement points to 0x64dfb50,
the memcmp GLOB_DAT slot. Mutations cover those five fields, one opcode
and both caller destinations. The source and target hashes coincide
respectively with RE-001-node115-foundation-map-search/records.json
at start 38563488. Keep node115-foundation-map-search-24c6ea0 as the
single existing registration. No new byte credit or gate requested.

No comparison of whole callers, tree layout identity, linked libc,
runtime data or complete ELF. No captured execution. Next resolve how
0x23f64c0 constructs the perpetual cancellation iterator after a hit.
