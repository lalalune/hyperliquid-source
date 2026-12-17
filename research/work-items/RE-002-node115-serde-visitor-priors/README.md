# RE-002 · Original Serde Visitor candidates for node #115

The combined Rust sysroot, IndexMap and linked comparison registry exceeded
GitHub’s 100 MiB blob limit. GH001 blocked publication of the #115 results.
Following the Serde segments packet, the registry now pins this archive by
SHA-256 and uses a zero-based array pointer for each prior candidate.

The archive contains the original 21,052 prior candidate objects for the
Serde Visitor predictions in registry order at b978cb04b. All source paths,
relocation records, labels, unlinked results and target hashes are retained.
Each linked comparison still occupies one target interval. This storage
change adds no coverage and advances no acceptance gate.

Run `python3 -B research/work-items/RE-002-node115-serde-visitor-priors/verify.py`
and `make catalogue-check` from the repository root. The log records the
Linux x86-64 node #115 digest and archive digest. The check binds every
pointer to the same target interval as its original candidate.
