# RE-005 serialization | Forwarded consensus and opaque frame bodies

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at working base 088ffed6dec304b4a791602703355946d2577f69.

## Evidence and reproduction

Change types: non-ui
Proof of change: before.log records the missing import with the new test
on base. The borrowed replay-forward-frame reader selects only zero.
src/bincode-fork/src/forward.rs now composes the typed payloads directly
with the existing signature, timeout, header and quorum codecs.
Runtime logs: check.log records raw GNU output, tools, hashes and tests.
From the repository root with Rust 1.95 and the locked offline crates run

    bash research/work-items/RE-005-node115-bincode-fork-codec/forward-bodies/check.sh

Static image VAs. See RE-017-node115-replay-forward-byte-boundary for
the 58610b0 -> 4e48cc0 -> 5823750 -> 581f160 external sender and
RE-017-node115-replay-forward-typed-variants for the rechecked signed
table at 935b40. The first 20 bytes precede a raw byte selector.
Zero copies a counted opaque span. At 581f461/481 tag one writes a
scalar and quorum. Both 51ffde0 and the alternative 58263c0 emit count,
20-byte key, compact value and signature per row (tree or ring, already
ordered here). Tag two ends after 59681d0 and 5967060, without a proof
or attachment option. After the same signature, 5966b90 emits 20 bytes,
five 5822910 words and 32 bytes. 59676c0 instead emits 20 bytes, three
words and a quorum. 5b5b360 takes two 20-byte spans at +8 and +1c,
a compact dword at +30 via 5821f30 and compact qword at +0.
Complete selected FDEs and boundaries in check.log. See sibling
client-parent-writers and client-success-writers for shared children.

## Comparison and limits

Test results: 84 passed per locked profile. Six literal records exercise
all cuts for input and slice output, exact sized writes and suffix
retention. Shortening tag three's hash by one consumed the suffix and
failed the expected cursor check. Invalid tag and length vs budget
precedence are tested. diff.rs agrees with the prior borrowed reader
on 131725 prefixes across six lengths including 250/251 and 65535/65536,
checking successful spans and re-encoding. Shared scalar logic limits
independence. Only standard little-endian compact encoding is evidenced.

The reader is an inferred offline inverse. Its tag rejection, charges,
noncanonical input policy and errors are local, without native receiver
identity. No captured execution, transport, map construction, allocator,
ABI, indirect closure, byte comparison, masks, registrations or gate claims.
Next resolve tag five's signed word and nested optional collections.
