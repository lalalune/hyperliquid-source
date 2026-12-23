# RE-008 #3926 · Two mempool rejection reports

Can Rust recover both unregistered direct line writers that send a borrowed
error to 0x25fbb90, including the different second key widths and cleanup?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed main at `45bdeafe4ff102700e1fd6186ba8396f6b380345`. ELF VAs,
exclusive ends. Static only. New work MIT.

## Issue and prior evidence

[Consensus #3926](https://github.com/lalalune/hyperliquid-source/issues/3926)
is valid as remaining reconstruction work. The local
[RPC packet](../RE-008-i3926-rpc-update-worker/README.md) identifies the
repository and issue. No live issue metadata was consulted. The catalogue
has 3/4 consensus gates and one extent mismatch, the 10,646-byte error
encoder against 10,330 registered bytes. The [IP probe](../RE-008-node115-error-ip/)
already got 10,440. This link gives 10,323 and earns no encoder credit.
Following its incoming E8s found the registered registration path at
0x2e21840 and these two missing paths. The [clocked inventory](../RE-001-node115-clocked-writers/)
explicitly excluded them. The [event build](../RE-008-i3926-mempool-event-reports/)
covered the shorter status records and registration. Neither writer here
was registered. The seed catalogue has no inferred reference addresses.

## Observations

| Producer E8 | Name LEA / status LEA | Writer FDE | Key widths | Error offset | Raw equal | Fixed equal |
|---|---|---|---|---|---|---|
| 0x2e0d31b | 0x2e0d166 / 0x2e0d17b | 0x25ed1c0..0x25ed7ea | 32,32 | 112 | 1444/1578 | 1438/1438 |
| 0x2e1a92b | 0x2e1a74d / 0x2e1a768 | 0x25eeb10..0x25ef13d | 32,20 | 104 | 1447/1581 | 1441/1441 |

The producers reference add_rpc_tx and add_tx respectively and both
reference err at 0x61715a. The report pointers come from stack +0x50
and +0x1b0. Both writers collect the timestamp through 0x2506050, take
the two strings at +16 and +32, and pass key addresses +48 and +80
through slot 0x64e4d08. The borrowed error reaches 0x25fbb90 from
0x25ed4de and 0x25eee2f. Success appends two closing brackets via
0x2317660 before handing the owned text to slot 0x64e0018. Error cleanup
includes the call to 0x25f9bf0. FDE PC and length are checked directly
in the image using the work/index/node-115-fde.tsv coordinates.

## Inference and build

[pair.rs](pair.rs) models [timestamp, [event, key, second key, status,
error]]. Key and Peer are width hypotheses. Local and remote are inferred
from the labels. I propose consensus attribution for the specialized
error reports because both producers and the borrowed error are consensus
paths. The coordinator may apply the foundation attribution used for
the shorter generic reports. Count each interval once.

[build.py](build.py) reuses the MIT event probe, its schema with the IP
packet's NodeIp correction, and its licensed impl-serde formatter. Cargo
resolves the eight locked registry packages to same-version repository
vendor paths in a temporary copy because offline Cargo lacked cc 1.14.0.
[extend.py](extend.py) adds a fifth borrowed field to the scratch serde
tuple specialization, and moves the completed String into the line sink.
A let-else releases the temporary before that call. With if-let the same
inlining selection produced 1587 and 1599 bytes. The default compile and
a threshold-510 pilot provide actual LLVM remarks. Replay keeps the two
label header inlinings and the default writer decisions except the two
end-array extensions per writer. This retains the observed out-of-line
bracket writes. No target bytes enter compilation.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42.
Two clean builds agreed. Run at repository root with the #115 FDE index.

```sh
set -eu
p=research/work-items/RE-008-node115-m-consensus-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/pair.rs"
python3 -B "$p/build.py" >work/m-consensus-a.log
cmp "$p/offline.log" work/m-consensus-a.log
```

Proof of change: [candidates.json](candidates.json) contains two proposed
rows. [bodies.bin](bodies.bin) contains only complete unplaced compiler
sections. [records.json](records.json) records 35 zero RELA operands per
section. Each four-byte field uses destination minus field VA minus four,
with kind 2 PC32 for the bracket, 4 PLT32 for direct calls or 9 GOTPCREL
for slots. Every other byte must agree. The entire placed bodies agree
3159/3159. The linked probe also checks fixed bytes, direct internal
symbol roles and bracket data. All 3159 one-bit mutations, both length
controls per writer and redirected error calls fail.

Runtime logs: [offline.log](offline.log) gives raw counts, hashes and
field offsets/kinds/destinations in hex. No captured or linked probe
execution. make doctor completed. make verify passed artifact and import
checks then stopped at the existing tools/elf_index.py packet digest
mismatch. Full suite and catalogue integration are centralized.

No claims about private types, complete producer control flow, transitive
helpers, GOT contents, unwind equivalence, LSDA, runtime effects, whole
ELF or consensus gate completion. No shared registry or gate edits.

## Independent replay in another checkout

The original raw symbols remain in `records.json`. The replay keeps the
new raw report in `work/m-consensus-a-rebuilt.json`. For comparison of
the reports only, symbol names omit Rust's crate hash, LLVM's numeric
suffix and the hash in anonymous local labels. This has no effect on
comparison of code bytes, addresses, relocation sites or callee roles.
