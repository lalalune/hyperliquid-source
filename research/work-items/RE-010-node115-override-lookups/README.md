# RE-010 override lookup compared with both storage layouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The offline interpreter follows `0x2a8ab70` on synthetic tree and ring
records at exchange +0xa18, entering the native ring lookup at `0x24cd450`
and modelling the external fixed-width byte comparison. It records first
and second key lookups, the result and comparison counts in [vectors.tsv](vectors.tsv).
Cases include empty tables, missing keys, identity mappings, different
head offsets and repeated targets. See [override.log](override.log).

```sh
python3 -B research/work-items/RE-010-node115-override-lookups/oracle.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test override_lookup
```

The Rust projection checks the same 1,126 inputs. These are logical
results for the represented layouts. Allocator ownership, malformed native
pointers and byte identity remain outside this comparison. An override
still reaches the prior-key check at `0x2c05d84`. The node integration test
checks restricted original and effective keys separately and accepts a
restriction on an unused alias.
