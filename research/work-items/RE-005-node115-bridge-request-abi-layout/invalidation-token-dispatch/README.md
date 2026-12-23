# RE-005 #3917 bridge invalidation token cleanup dispatch

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 720f23cb32ab4e4aa6b68e5002158237c73d89b1. Static comparison only.

## Reproduce

From repository root with Python assertions enabled and the vendored
RE-009-i3923-bridge-message-token-fold-115 MIT harness, run

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-token-dispatch
bash "$d/run.sh" >work/dispatch.log
cmp "$d/offline.log" work/dispatch.log
~~~

Two separate locked offline release builds with ThinLTO and saved objects.
Tool versions, flags and hashes are in run.sh and offline.log.

## Evidence

Change types: non-ui
Test results: Both builds give 0/36 raw and 36/36 placed bytes with no mask. All nine individual word changes and a four-byte base shift fail.
Proof of change: The bridge fold harness now locates its recursive drop table independently of the target LEA and reproduces the complete data window. RE-010-node115-action-struct-hash already identifies shared dispatch. The new check solves placement from the bridge object's RELA records and tests uniqueness across aligned .rodata.
Runtime logs: [Raw records, bytes, target instructions and controls](offline.log).

The cleanup edge from 0x3d93f6d into the FDE [0x3d8fae0,0x3d8fc71)
is recorded in sibling invalidation-unwind-tables. At that text placement
the first PC32 addend determines a unique aligned candidate by adding
each signed word to its own VA. For all nine slots compute S+A-P using
the function section VA, compiler addend and slot VA. Check the
independent LEA at 0x3d8faf8 only after finding the table.

Tags 0,3,4,5 reach the epilogue. Tags 1,2,6 share the byte buffer path.
Tags 7 and 8 select separate child loops. The unsigned above-eight edge
takes tag 9 to the third loop without reading another word. Variant names
follow the probe enum. No validity claim for out-of-domain Rust values.

## Limits

Controller candidate for shared .rodata [0x7bdfb4,0x7bdfd8), no overlap
seen in research/data-windows.json or its data-windows directory.
Preserve existing rust-core text ownership. This does not establish global
linker layout, runtime destruction or a full gate. Next place all text
relocations for token and vector cleanup from the same build.

The recorded run reused the two saved release directories from sibling
invalidation-unwind-tables with identical tool and input hashes.
