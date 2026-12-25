# RE-007 #3916 • Which account balances produce spot rows?

Risk, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 8cc81718ad55dcc4c174d871de51fcc4891d3d66. Independent MIT
Rust in src/node115-risk-spot-balance-guards/src/{lib,producer}.rs.
The storage callback previously required already produced rows. Now
producer::fold appends one partition from sorted account balances.

## Reproduce

From repository root on Linux AMD64, Python 3, Capstone and rustc
versions in offline.log. Existing Cargo.lock. Only rebuilt Rust runs
natively. The probe uses rustc --edition=2021 -O twice.

    d=research/work-items/RE-007-node115-risk-spot-balance-guards/collector-fold
    python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --release --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml

## Evidence

offline.log records ELF VA FDE hashes, caller slices and both full
callees. At 0x3bf465a two words at +0x378 precede the pointer to
the user pair and token references. 0x3c6de10 forwards all three
words. 0x3d9d205 passes the first two as base and length and the
address of the last word on the stack. The short path at 0x3ebd619
passes these to the fold. This establishes a contiguous partition
view, without assigning a type to the entire enclosing state.

0x3914b40 steps 112 bytes, skips a 20-byte match at +88 against
the first user, and searches by the first token. Ring search calls
0x45584b0 then wraps the logical index and reads +8 at stride 32.
Tree equality reads +0x60 plus 24 per index (r8 already decremented).
At 0x3914d31 the second token joins a nonzero amount. Output stride
40 includes four unassigned bytes modeled as zero and excluded from
comparison. The existing p15 scan and foundation search catalogue
windows remain separate from this risk-specific implementation.

## Results and limits

x86_115 interprets both functions without hooks with a prefilled
vector and spare capacity. Cases cross five ring heads, internal tree
with two leaves and null root, eight queries and 22 user variants.
Log samples list map, query, changed byte (20 identical, 21 second
user), then emitted words or dash. Two builds matched 1232/1232.
Changing exclusion, lookup and zero filtering lost 24, 252 and 126
cases. All 14 crate tests passed. No compiled identity comparison,
masks, registration or gate. Valid unique maps assumed. Growth, unwind,
parallel splitting and merge order remain open. Next compare partition
output through storage and the guard input on mixed accounts.
