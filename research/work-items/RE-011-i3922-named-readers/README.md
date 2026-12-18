# RE-011 #3922 · Named block argument readers

Component evm-rpc, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b659f4b9efc79b7f76fd80ae79360d08b696bdea. This extends the call mapping in
RE-011-i3922-evm-rpc-ownership-count-map and the registration evidence in
RE-011-node115-whole-evm-rpc-proof with independently compiled Rust comparisons.

## Observations

Each row is one complete .eh_frame FDE in link-time ELF VAs, end exclusive.
The first callsite is in the request poll, the second in its from_trait wrapper.
The two number readers have distinct callers and FDEs. They implement one schema.

| Method | Call sites | Reader | Bytes | Raw equal | Relocations | Equal outside |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| eth_getBlockReceipts | 0x2d0d42e → 0x1d74ee0, 0x1d74f29 | 0x1e64540..0x1e64c72 | 1842 | 1669 | 45 | 1662/1662 |
| eth_getSystemTxsByBlockNumber | 0x2d05182 → 0x1d735d0, 0x1d73619 | 0x1e94260..0x1e94856 | 1526 | 1352 | 46 | 1342/1342 |
| eth_getBlockTransactionCountByNumber | 0x2d0a46b → 0x1d73b60, 0x1d73ba9 | 0x1f92200..0x1f927f6 | 1526 | 1350 | 46 | 1342/1342 |

The receipt reader calls 0x26e32c0 at 0x1e646e9 and 0x1e648cf. Its key
checks distinguish lengths 8 and 7 and the error data spells block_id.
The other two call 0x26e9e00 at 0x1e943ec/0x1e945a6 and 0x1f9238c/0x1f92546.
Both test the six-byte name number and reserve tag 6 for failure.
The inferred schemas in readers.rs reproduce the map and sequence arms,
including required fields, duplicate rejection, ignoring other keys, and
blockId as an alias sharing block_id's presence check. The sequence arm
does not imply these polls route positional input to these functions.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0, GNU c++filt 2.42, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7. Use two fresh work directories.

```sh
p=research/work-items/RE-011-i3922-named-readers
for d in work/read2 work/read3; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/read2 work/read3
cargo +1.95.0 test -j 4 --quiet --manifest-path work/read2/Cargo.toml --offline --locked
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The build reuses the MIT RE-002-node115-elf-json-struct-readers harness,
lock and capture mechanism with its vendored serde 1.0.229 and serde_json
1.0.154. It substitutes readers.rs and tests.rs, omits stand_ins.rs and
expands dependency paths for the scratch directory. Release flags include
ThinLTO, 16 CGUs, opt-level 3, overflow checks, v0 mangling and save-temps.
Only compiler objects are compared. The release link is disabled. Only
synthetic Rust tests run. No captured ELF execution.

The verifier uses the RE-002 extractor and replay to compare STT_FUNC
bodies, visitor naming functions, constant bytes, referenced vtable words,
panic locations (including its documented read.rs 597 → 570 adjustment)
and helper destinations. Each of 26 demangled roles has one destination
across the three readers. records.json retains the raw models, difference
offsets and edges. bodies.bin concatenates models in order, including
support functions without separate credit. Only four bytes per object
PC32, PLT32 or GOTPCREL field are masked. Truncation, a changed opcode,
an omitted relocation and a redirected key reference fail for each body.
To regenerate use --write with both builds. To register use --register
then make catalogue. offline.log holds the comparison and test output.

## Limits

Three of ten attempted FDEs qualify by relocation, none raw. No gate change.
The scalar decoders are stand-ins with inferred layout and explicit destination
checks. Tests use synthetic scalar values and exercise only the enclosing guards.
The original field types, helper bodies, full data/vtable identity, linked
placement, CFI and exception tables remain open. The candidate lengths for
0x1ebbd40 and 0x1f8bba0 are 1974/2000 and 1846/1867 respectively, with
different error path merges. The address-only reader 0x1f2ab10 is 1800/1712,
0x1f4f020 is 3201/3326 and 0x1f5cc20, 0x1f87830 and 0x1f970a0 are each
2627/2581. Their build hashes are recorded without registering those models.
Next isolate how the address reader's returned bytes split at offsets 7 and 8
before rechecking the three address-plus-block consumers.
