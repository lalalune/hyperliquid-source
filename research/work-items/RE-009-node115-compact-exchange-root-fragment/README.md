# Project ten Exchange root slots from the materialized compact checkpoint

HL115-004 / RE-009, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [direct fields](../RE-009-node115-rmp-exchange-direct-leaves/README.md) and [limits and scheduling](../RE-009-node115-rmp-exchange-limit-leaves/README.md) comparisons start with a named MessagePack checkpoint and separately supplied raw export. The integrated ABCI crate previously accepted externally constructed reduction rows. This contribution joins a bounded, materialized 0x42c8-byte compact image to that crate's existing reduction row type.

The verified compact capture and matching visitor widths place the two finite binary64 bit patterns at +0x4220 and +0x4238, three u64 words at +0x4228, +0x4230 and +0x4270 and four Boolean bytes at +0x42ac through +0x42af. The existing compact restore reader checks size, expected height at +0x28 and the optional freeze tag at +0x10e8. For the ordinary freeze option, absent produces only marker child 1; present produces value child 0 and marker child 1. The marker uses an eight-byte unsigned preimage. The selected row indices stay in native order with gaps between them. Unknown slots cannot be supplied to a complete-root operation from this fragment alone.

From the repository root, with Python 3 and `blake3==1.0.8` installed:

```sh
python3 -B research/work-items/RE-009-node115-compact-exchange-root-fragment/reference.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test compact_exchange_fragment
```

The reference reruns both prior packet native checks, then uses the independent BLAKE3 Python package on separately specified preimages. The [fixture](reference.tsv) contains three optional-freeze states, ordered paths, preimages and digests. The Rust fixture uses poison bytes for unused fields and distinguishes absent from present zero. It checks height and length failures, a bad freeze tag, a noncanonical flag, and a nonfinite input from outside the attributed finite checkpoint domain. This is a synthetic same-height comparison on a materialized object, without a claim about a live root or an external replay expected digest.
