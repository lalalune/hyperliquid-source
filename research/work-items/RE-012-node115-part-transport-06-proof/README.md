# RE-012 #3911 · LZ4 match extension on Linux x86-64 node #115

Base 9ec5f780ecdb112366fdb99e1096568d990782c7. Static target
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

The coordinator can upgrade existing foundation dependency window
`node115-w2-thinlto-477e7c0` from 365 to 385 equal bytes. No new extent,
first-party credit or gate change. The compiler output after placement is
`work/transport06-linked.bin` (offset zero, 385 bytes, SHA-256
`e0bc560bcb7c7190f40f2f07a650d9f0fb4e0f269b54ccfc57e59c076a8cd1c0`).
The comparison has no masks. The seed catalogue is empty.

The assigned transport crate has no Cargo dependencies. Its no_std lib.rs
implements bounded forward extension, probe.rs is a std line adapter and
tests/contract.rs checks cursor precedence, the six-byte reserve, all second
word mismatch lanes and overlapping inputs. Short left inputs are rejected
by this adapter. The body identity here belongs to the separate MIT
lz4_flex 0.11.6 safe-encode implementation (Pascal Seitz, 2020) pinned by
RE-002-node115-thinlto-wave2-census/w2a/Cargo.lock. No source edits to the
adapter were needed.

## Replay

From the root with the pinned .crate in the Cargo cache, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 on Linux AMD64, run

```sh
p=research/work-items/RE-012-node115-part-transport-06-proof
mkdir -p work
make doctor >work/t06doctor 2>&1
make verify >work/t06verify 2>&1
CARGO_BUILD_JOBS=2 cargo +1.95.0 test --locked --offline --manifest-path src/node115-lz4-match-extension/Cargo.toml
python3 -B "$p/verify.py" >work/t06replay
cmp "$p/offline.log" work/t06replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and verify passed on the base. tests.log removes the checkout prefix.
offline.log records the fresh source and target comparison. The verifier
extracts the hash-checked archive under work and builds an rlib plus a
two-call ThinLTO consumer with overflow checks. Neither executable runs.
An exploratory isolated export with inline disabled and END_OFFSET=6
produced 393 bytes with a subtraction overflow call, failing the extent
test. Building through the public compress and compress_with_dict APIs
reproduces the prior unlinked section hash and 345 matching bytes.

## Observations and interpretation

The three indexed .eh_frame records are checked directly using their shared
CIE and PC-relative start and range fields. Both caller partitions contain
direct calls at 0x477ebb5 and 0x477f2b5. All 113 instructions in
[0x477e7c0,0x477e941) are reachable in the static CFG treating the five
failure calls as terminal. This is structural reachability only.

Five GOTPCREL fields use the prior hash-pinned external-slots-link symbol
bindings (record 1320 in its comparison), with RELATIVE writers checked.
This reproduces its 365-byte result. For each remaining PC32, follow the
compiler's relocation to its Location and file relocation, then require
a unique .data.rel.ro record indexed by path suffix, line and column
through .rela.dyn and .rodata. Local and target path prefixes differ.
Each signed field uses S + A - P with A = -4. Target instruction operands
supply no placement values. Target disassembly was inspected during
development. This is a replay of known layout, not a blind build prediction.

| Branch VA | Field offset | compress.rs line, column | Inferred operation |
|---|---:|---|---|
| 0x477e7de | 311 | 109, 27 | left slice bounds |
| 0x477e7ea | 327 | 110, 29 | candidate slice bounds |
| 0x477e8e0 | 349 | 143, 5 | final cursor addition |
| 0x477e8cc | 362 | 125, 13 | mismatch cursor addition |
| 0x477e8d8 | 375 | 141, 5 | scalar tail count addition |

Flipping bit zero independently in each of those five linked displacements
fails the same whole-body comparator. The result depends on existing GOT
bindings and target data placement. Caller bodies, panic implementation,
full unwind contents, whole-ELF layout and runtime behavior remain outside
the comparison. Next check the two compression caller bodies independently.
