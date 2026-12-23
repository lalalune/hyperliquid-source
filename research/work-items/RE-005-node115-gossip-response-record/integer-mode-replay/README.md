# RE-005 · Gossip record replay on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The exact-integer check stopped the existing record generator before its
35,692-case comparison. The generator and two native mutation witnesses
converted the mode into a Boolean as they called the checked relation.
Passing the existing integer through keeps the stricter input checks
intact. The frozen fixture and comparison results are unchanged.

The [replay log](offline.log) includes the failing call, commands, source
revisions, fixture digest, Rust results and negative controls. The target
witnesses are static comparisons. No capture ran and no new interval or
module gate is claimed.
