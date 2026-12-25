# RE-006 #3915 · Caller bytes in priority ring rows

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker nested-orderbook-029, non-UI static proof only. Base
`ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Boat's initial fast-forward
failed on a missing LFS owners.tsv.gz object. The child had no diff against
origin/main at 555fb89135ff94a083b57490d6c5a20435ddf157. Only this packet
is submitted. The initial checkout passed make doctor and make verify
(39 imports, 10044 manifests). No clean latest-main or full suite claim.

## Question and result

Which caller bytes reach the slot selected by the child? The existing
[append packet](../RE-006-node115-book-ring-append/README.md) lists the
four calls and [first-word correction](../RE-006-book-ring-source-fix-115/README.md)
binds row[0:8]. This proof adds a different field across the caller boundary.
On the checked paths the destination **row[16:28]** receives the twelve
bytes read from **[entry R9 + 0x60, entry R9 + 0x6c)** at caller copy time.
Ranges are half-open. R9 denotes the outer insert caller's sixth integer
argument register. Its pointee can change before the read.

## Observations

All addresses are ELF VAs. verify.py checks six actual .eh_frame FDEs,
decodes from their starts and follows direct edges plus one signed
table-relative switch entry (index 2) per caller. offline.log gives
the instruction count along each structural witness and intermediate VAs.

| Caller start | R9 spill | Derived pointer spill | Copy start | RDX buffer | Call | Twin |
|---|---|---|---|---|---|---|
|5901dd0|20|198|5903e89|2e0|5903fab|5911890|
|5905cf0|18|b8|59080f6|a90|5908216|5911b30|
|5909b30|20|198|590bbe9|2e0|590bd0b|5911890|
|590da50|18|b8|590fe56|a90|590ff76|5911b30|

Spills and buffers are hexadecimal offsets from each caller's fixed RSP.
The caller reloads the derived pointer into RCX, copies the dword at +8
and qword at +0 into the buffer, and passes its address in RDX. Both twins
save RDX in R15 then at stack+0x28 on the order+0xd8 == 1 arm. After shared
insert (0x58df360 or 0x58df790) and registration (0x4dbe910), they recover
the pointer and stage its qword at stack+0x6c and dword at +0x74.

The 16-byte load starts four bytes earlier at +0x68. The corresponding
store at 0x5911acf or 0x5911d6f starts at row+12. Thus the staged qword
lands at +16 and dword at +24. The address uses buffer + 32 times the
one-wrap sum of old length and head. The equality arm reloads capacity
and length after the grow call and rejoins before the head read.

## Interpretation and limits

The child src/node115-priority-three/book-ring-append is an independent
no_std slot projection with no dependencies. Its parent manifest declares
no child dependency. Directory nesting alone gives no production call.
The child tests exercise coordinates and validation. The offline Python
verifier supplies the payload evidence. No captured code was run.

The routes establish conditional data flow. They do not establish branch
feasibility, exhaustive dispatch, or a semantic type for the twelve bytes.
Assume ordinary SysV preservation, normal returns and no indirect alias
writes to the private spills or staged bytes, including across helpers
receiving a buffer pointer. Direct stack overlap checks are path-specific.
No attribution of row[12:16], padding, helper internals or new FDE membership.
Coordinator candidate is the field binding only. No gates or byte credit.

## Offline replay from repository root

Use Capstone 5.0.7 and pyelftools 0.32 (focused FDE parser).

```sh
p=research/work-items/RE-006-node115-nested-orderbook-029-proof
python3 "$p/verify.py" >work/029replay
cmp "$p/offline.log" work/029replay
cargo +1.95.0 test --offline --locked -j 2 --target-dir work/029target --manifest-path src/node115-priority-three/book-ring-append/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

child.log records four passing tests. offline.log retains the three
negative results. After digest verification the verifier changes one
decoded instruction's source displacement from 0x60 to 0x68, then separately
changes each twin's store displacement from 12 to 16. Each modified byte
sequence is decoded again and must fail at that specific instruction.
