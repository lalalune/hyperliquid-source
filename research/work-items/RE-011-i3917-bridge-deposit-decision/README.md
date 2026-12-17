# RE-011 · #3917 · Bridge2 deposit vote decision

Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5b43092ef2`. One first-party bridge FDE at ELF VA
`0x3f0e670..0x3f0e91a`, formerly a bracketed lead in the mapped inventory.

## Which report leaves the tracker?

The two edges at `0x44d65d7` and `0x44d660b` in the
[deposit handler](../RE-011-i3917-bridge-deposit-report/) call this wrapper.
The first path records a vote on a finished event and discards the decision.
The second passes the result on. The wrapper saves the original key pointer
in r14 and calls the vote insert at `0x368d380` from `0x3f0e6a2`.

At `0x3f0e6ac`, an initial word of `0x8000000000000001` in the 96-byte
return area means no decision. The wrapper writes tag 6 at output +56.
Otherwise it pairs the 64-byte original event key with the final 32 bytes
of the **returned decision**, even if the submitted report differs.
The loads from stack offsets 0x178 and 0x188 and the output stores at
+64 and +80 establish the source of those bytes. The two voter sets in
the first 64 bytes are released. The flat paths use strides 32 and 20.
The tree paths drain different iterator instances. If the first release
unwinds, `0x3f0e907` calls the member-set cleanup routine.

## Reconstruction and checks

[Independent Rust probe](src/main.rs) uses a six-variant event, two
deque/tree sets and an optional decision. Names and types are inferred
from the [deposit vote analysis](../RE-011-node115-bridge-deposit-votes/)
and the observed layouts. The insert fixture returns a supplied decision.
The tracker pointer and last three inputs are opaque to the wrapper.
This comparison covers argument forwarding and the projection only.
The first-member and first-validator functions keep both iterator
specializations out of line and identify their source symbols separately.

[Comparison](records.json) records 652/682 raw bytes equal and 650/650
equal outside five PLT32 and three GOTPCREL fields, each four bytes with
addend −4. [body.bin](body.bin) contains the unmodified post-ThinLTO
object section. The verifier checks the two distinct iterator destinations
against the exact FDEs at `0x3911120` and `0x39094e0` and their respective
0x1d0 and 0x148 node sizes. The cleanup FDE at `0x3f1c650` also calls the
member iterator. Both deallocations and panic-in-cleanup follow RELATIVE
slots. The unwind PLT jump resolves to the named JUMP_SLOT. No other fields
are masked. No callee receives credit. In particular the probe's standalone
iterator bodies differ from the target and are excluded.

## Reproduce

From the repository root with Python 3.12, pyelftools 0.33, Rust 1.95.0
and cached Cargo.lock dependencies including tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-i3917-bridge-deposit-decision
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/decision-test
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline log](offline.log) includes before/after overlap checks, independent
clean release builds, byte flips, relocation omissions, redirected calls,
wrong symbols and addend changes. The initial `--write --before` run needs
the pre-registration registry. No captured executable ran. Identity and
the full denominator remain open. Next question for the deposit path is
how `0x368d380` constructs the returned voter sets and report.
