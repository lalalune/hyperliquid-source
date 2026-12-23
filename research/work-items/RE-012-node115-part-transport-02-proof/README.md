# RE-012 #3911 IPv6 address prefixes in transport

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested changes over 0010df541247368a9c7a766b44da5b31c066b551. The verifier
prints both Rust source hashes. New work is MIT.

## Evidence

Change types: non-ui

Proof of change: src/node115-ipv6-groups/lib.rs previously exposed only
read_groups. Its private hex and IPv4 helpers and input_only_driver.rs
cover group parsing. The standalone crate has no external Cargo dependencies.
New crate root prefix.rs re-exports the existing API and read_ipv6_prefix composes that reader with a transactional cursor, gap
placement and std::net::Ipv6Addr word conversion. tests/adversarial.rs now
covers both success with leftovers and full descriptor rollback. The new
packet driver accepts hex inputs only and reports pointer delta, remaining
length and payload or failure.

Test results: 7 Rust tests passed. Both rustc 1.95.0 builds agreed with the
static model on 682 prefixes each, including 193 failures. From repo root
with work/ present, run in Bash with pipefail enabled.

```sh
set -eo pipefail
p=research/work-items/RE-012-node115-part-transport-02-proof
cargo +1.95.0 test --manifest-path src/node115-ipv6-groups/Cargo.toml --offline --locked -j 2 --target-dir work/t02-target
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: tests.log and offline.log retain the offline results including
tool versions, selected instruction bytes, case hashes and negative controls.
Exact log comparison assumes the recorded tools and library revision.

## Observations

GNU readelf -wf confirms both indexed FDEs. Capstone decodes all 89
instructions of 0x167d090..0x167d1e5 and checks direct jump boundaries.
The two calls at 0x167d0c1 and 0x167d152 target 0x1686080..0x168625d.
Count eight bypasses the DL bit test. Otherwise an IPv4 tail or a failed
double colon leads to tag zero and restoration of both descriptor words.
The second colon comparison follows provisional cursor writes. The second
call has capacity seven minus head count. At 0x167d17c the GOT relocation
identifies memcpy. The destination ends at the eighth word after copying
twice the suffix count in bytes. Packed shifts and OR swap each word.

## Interpretation and limits

The wrapper consumes a prefix. For seven words followed by ::9 the zero
capacity leaves 9 unread. Even ::: succeeds with one colon left. Requiring
end of input here would change behavior. The static dataflow model visits
all 61 instructions from 0x167d09f up to the epilogue at 0x167d191 across
the corpus. It assumes synthetic disjoint buffers and ordinary memcpy,
and handles only the observed operand and flag uses. It excludes frame
setup, teardown and panic blocks. The regex group summary checks count,
flag, consumption, remainder and returned words against 85 target-smoke.tsv
rows from RE-012-ipv6-groups-115. It does not independently interpret the
callee for every new case. RE-012-snapshot-ipv6-wrapper-gap-115 supplies
prior static context. Only final observable results are compared.

Changing the second colon immediate to semicolon in a private bytearray
produced 475 disagreements. Reducing seven to six produced 158 after
excluding seven-word heads to avoid entering the mutant panic path.
The original ELF was neither executed nor modified. No ABI, whole-string,
network or compiler identity claim. Both intervals already appear under
foundation as node115-std-167d090 and node115-thinlto-1686080. No additional
registerable bytes or gate change.

An initial in-place addition failed make verify because the earlier group
packet pins lib.rs (Packet file digest mismatch). That file was restored
byte-for-byte. Cargo.toml now selects prefix.rs, which includes the unchanged
group unit by path. Existing standalone group builds retain their original
entry point. No prior manifest changed.
