# RE-002 #3929 · Do both dependency censuses still cover their registered bodies?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependencies. Base `1ea8993f74015a72e62f4db038bac89fd5754044`.
The two test changes from `702dc764a39d5d95e9e28277d78ccb83d837df44`
use the existing shard loader. The [placement withdrawal](../../RE-001-node115-placed-credit-revert/README.md)
still applies.

The [runtime](../census.json) and [Wave 6](../../RE-002-node115-rust-vendor-wave6-census/census.json)
packets both had zero inline entries. Their tests passed without running
the registered-body comparison. Reading all 75 shards revealed 540 rows.
The tests now require the same multiset of start VA, exclusive end VA and
target body SHA-256 as each packet, even if a whole group disappears.
They then check the live source bytes, attribution and relocation results.

| Packet | Compared bytes | Raw-equal bodies | Qualified only | Unmatched |
| --- | ---: | ---: | ---: | ---: |
| Runtime | 164,115 | 170 | 130 | 0 |
| Wave 6 | 145,845 | 129 | 111 | 0 |

These are existing registry results on the base, including later candidate
replacements. The original compiler trials and masks remain in the two
packets. This replay assigns no new bytes, ownership, link predictions or
component gates. It does not establish the original dependency graph.

## Reproduce

On macOS arm64 with Python 3.12.14 and pytest 9.2.0, from the repository root,
run the following offline checks against the authenticated inputs.

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -B -m pytest -q --tb=short \
  tests/test_rust_tls_runtime_census_115.py \
  tests/test_rust_vendor_wave6_census_115.py tests/test_placed_credit_revert_115.py
```

The [log](offline.log) gives the test file digests, example ELF VAs and
body hashes. For the controls, alter only the direct test input returned
by `byte_progress.load_registry(ROOT)` in memory. Remove every row with the
packet prefix, remove its first row, replace the first target hash with 64
zeros, or reduce its end VA by one. Leave peer scans, the underlying files
and the coverage loader unchanged. Each change fails the new check. On
the base neither test called the coverage loader, even with intact inputs.
The next open question is which later placements reproduce from an
independent link without consulting target destinations.
