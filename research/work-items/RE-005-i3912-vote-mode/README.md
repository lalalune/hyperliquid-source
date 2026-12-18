# RE-005 #3912 · Mode in pretty JSON global votes

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 385e3aa69b. Static analysis only. Do the tags kkk and mmm
share a payload writer, and how does its fourth variant pass its value?

## Evidence

The two vote writers reach one Mode body along four paths. All addresses
are ELF virtual addresses. The tagged writer loads the three-byte key
before its call. The plain writer tail-jumps to a specialization which
loads the key itself. The verifier decodes each edge from the enclosing
FDE start and checks the RIP-relative literals against the pinned file.

| Vote writer | Transfer | Intermediate | Key instruction | Key | Call to Mode |
|---|---|---|---|---|---|
| 0x53bf840 | 0x53bf9da | 0x51232a0 | 0x53bf9bd | mmm | 0x51233f0 |
| 0x53bf840 | 0x53c1db8 | 0x511d0c0 | 0x53c1d9b | kkk | 0x511d210 |
| 0x53bda70 | 0x53bdb2e | 0x5326790 | 0x532688d | mmm | 0x53268e5 |
| 0x53bda70 | 0x53be664 | 0x532d990 | 0x532da8d | kkk | 0x532dae5 |

The FDE [0x53a6710, 0x53a6863) corresponds to file offsets
[0x53a5710, 0x53a5863). Its first load reads a word discriminant.
The table at 0x92298c has relative destinations at function offsets
20, 131, 60 and 100. In discriminant order, the keys are e, n, t and m.
The first three paths write quotes and call the escaped string writer at
0x53a67c1. At 0x53a6774 the fourth moves the payload base to rcx,
adds eight and tail-jumps at 0x53a678e. The helper at 0x532a800
dereferences that pointer at 0x532a95f before calling the u64 formatter
at 0x532a967. The inferred model uses a wrapped word for m. Exact private
type names and invalid-discriminant behavior are unknown.

## Implementation and comparison

The probe combines the repository Mode derive and the MIT vote-pretty
Value model, retaining the writer in the P12 harness. OtherMode wraps
the same local Mode. The build keeps format_escaped_str_contents out of
line in a scratch serde_json 1.0.154 copy. ThinLTO uses eight final units,
overflow checks and both inlining thresholds at 320. These are reproduction
choices. The plain u64 control yields 336 bytes. With the wrapper and
unmodified JSON dependency the compiler produces 120 bytes.

Two probe builds over shared locked dependencies give identical
[bodies.bin](bodies.bin) and [census.json](census.json). One complete
STT_FUNC section, 299/339 bytes equal raw and 295/295 equal outside
eleven zero four-byte object RELA fields with addend -4. Five PC32
fields reference the literals and table, six PLT32 fields name calls
or a tail jump. Six CFI rows agree and both LSDAs are absent.
The replay checks truncation, extension and a bit flip at every byte,
including redirections that a masked body comparison alone would miss.

The same build qualifies 0x50a3510 over 552 bytes, with all ten fields
checked against reserve calls, memcpy and the 256-byte escape and
16-byte hex tables via dynamic relocations. The reserve implementation
at 0x5963a10 remains 298 compiled versus 142 target bytes. The numeric
newtype helper at 0x532a800 remains 884 versus 993. No vtable reference
was observed in Mode. Only Mode receives credit, once across four paths.
No gate change. Placement, recursive helper identity and integrated
behavior are open. Next isolate when LLVM inlines the u64 writer yet
retains the pointer argument in 0x532a800.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, Bash, patch and binutils
2.42. Use fresh output directories. No probe or captured binary runs.

```bash
p=research/work-items/RE-005-i3912-vote-mode
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --target-dir work/deps71
for i in c d; do
    bash "$p/build.sh" "$PWD/work/deps71" "$PWD/work/modes71$i"
done
python3 -B "$p/census.py" work/modes71{c,d} >work/mode71-replay.log
diff -u "$p/offline.log" work/mode71-replay.log
objdump -d -Mintel --start-address=0x53a6710 --stop-address=0x53a6863 artifacts/node/115/hl-node
```

Initial capture used --record, followed by --register through the shard
helper. The [offline output](offline.log) includes the controls and hashes.
