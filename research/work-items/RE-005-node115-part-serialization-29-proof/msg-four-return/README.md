# RE-005 #3907 · Does Msg tag 4 read another field after the QC?

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fd6671663f4579b8be79d0ba32beee2af3cfa8a7.

## Reproduce

From repository root using the versions recorded in offline.txt run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/msg-four-return
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only static ELF analysis and local Rust. Source hashes are snapshots.
The replay includes msg-four-body and msg-dispatch. Use this check
for both current arms. The historical msg-header-arm object check
expects the earlier single-arm dispatch and is preserved at its revision.

## Evidence

Change types: non-ui

Proof of change: src/node115-bincode-container-codec/src/lib.rs previously
returned Pending with the entire tag 4 payload unread. decode_msg_step
now reads the shared tail then the tag-specific body through return.
Pending remains a reconstruction boundary on five tags.

Runtime logs: offline.txt gives the two-build comparison, raw instructions,
relocation symbols and offline tests with checkout prefix removed.
Within ELF VA FDE [0x2b6aea0,0x2b6bae9) the table at 0x604ba4 selects
0x2b6b06d. Both 0x2b6b075 and 0x2b6b0cf pass the reader saved in r14.
The first result word 1 and second result sentinel 2^63+1 take the
0x2b6b3c1 error path ending with discriminator 2^63+7 at 0x2b6b055.
Success adds three to the sentinel at 0x2b6b663, joins 0x2b6b8d7,
stores the outer address at +0x178 and discriminator at +0, and
returns without another read. Address and QC names remain inferred.

## Results and limits

Test results: 48/48 debug and release, including 99 tag 4 cuts through
the first row and all seven selectors. tests/msg_header_arm.rs checks
the 96-byte reservation from parent-rows. Limits 298 and 308 fail
after the widened count. Limit 309 succeeds with 298 charged and a
suffix byte untouched. The two optimized object reports agree.

Conditioning on helper results gives the same reader call sequences
on six normal paths over tags 2 and 4. The trace visits 270 distinct
target instructions in those arms and all 154 in the partial compiled
step including pending and prefix error. Eight target and four compiled
mutations rejected. This compares branches and call roles only.
No masks, full caller byte comparison, output ABI identity, linked
helper closure, unwind, registration or gate claimed. The body extent
and error helper mismatches remain. Next trace tag 3 at 0x2b6b1b2.
