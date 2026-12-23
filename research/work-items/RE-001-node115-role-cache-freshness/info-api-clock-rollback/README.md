# RE-012 #3921 — Info API role reuse after clock rollback

Component info-api, Linux x86-64 #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. This extends the parent
RE-001 cache evidence with an independent Rust admission comparison.

## Evidence

The direct call at ELF VA 0x29765a6 reaches FDE [0x2969e50,0x296a38d).
See static.log for bytes and parent request.gnu.txt for full control flow.
On a hit the code saves the role, count and date, then supplies 120 to
the time helper at 0x296a150. After conversion, [0x296a21b,0x296a25c)
compares expiry with the request clock (signed date, unsigned second,
unsigned fraction). Both unequal-date/second and tied-second paths require
count >= 61. Strictly later expiry reaches 0x296a0c1, which copies the saved
role and returns ready. Only the refresh path at 0x296a25c checks the
original date for count retention. There is no lower bound on request time
relative to write time on this reuse path.

## Implementation and comparison

Removed the additional write-time check in src/info-api/src/role_cache.rs.
The old test asserted a refresh during rollback. New cases exercise one
nanosecond, same-hour, cross-hour and next-date rollback at counts 60/61.
check.rs uses the actual module with synthetic same-day addition. replay.py
compares it with the parent operand projection, including count zero and
u64::MAX and one nanosecond either side of expiry. The parent counterfactuals
alter threshold, strictness and retention. Before, 8/36 disagreed (all four
future writes at 61 and MAX). After, 0/36 disagreed. Reuse rows echo the
input count for comparison only. See before.log, after.log and tests.log.

## Reproduce

From repository root with versions in static.log and Capstone 5.0.7, run

```sh
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-clock-rollback
python3 -B "$d/replay.py" > /tmp/role-replay && diff "$d/after.log" /tmp/role-replay
python3 -B -m unittest discover -s tests -p test_node115_role_cache_freshness.py -v
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml
for range in '0x29765a6 0x29765ab' '0x296a0c1 0x296a156' '0x296a21b 0x296a291'; do
  set -- $range
  objdump -d -Mintel --start-address=$1 --stop-address=$2 artifacts/node/115/hl-node
done
```

For before.log use a separate base checkout with this packet copied in and
run the same replay (expected exit 1). Only reconstructed Rust runs.

## Results and limitations

170 Rust tests and four parent evidence tests passed. Static projection,
no node execution, masks, compiled window, registration or gate claim.
Expiry conversion and hour classification are supplied assumptions for
these fixtures. No end-to-end handler or concurrent cache claim. Next verify
the calendar helper chain including nonrepresentable sums.
