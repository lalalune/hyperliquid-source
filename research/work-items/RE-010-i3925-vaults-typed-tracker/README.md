# RE-010 #3925 | Typed SubAccountTracker pretty JSON writer

Vaults on Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b3cb0dcbab. Can the two SerStructFam21 windows be recovered
with actual ordered maps, including the two out-of-line collectors?
The comparison is static. No target, visor or harness is run.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2) and
cargo 1.95.0, use fresh work/v26/{typed,control,e1,e2,e3} paths.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-typed-tracker
d=research/work-items/RE-002-node115-trading-state-encoders
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
bash "$p/build.sh"
python3 "$p/check.py" >work/v26/typed-replay.log
cmp "$p/offline.log" work/v26/typed-replay.log
```

Use --write to regenerate object.bin, placed.bin and records.json.
Use --register followed by make catalogue to replace the two vaults
candidates via tools/vaults_registry_i3925.py. Preserve both earlier
layers. The four generic collect_seq bodies are evidence only. They
belong to dependency work and earn no first-party credit.

The existing MIT harness provides the Cargo.lock, SubAccount, User,
SubAccountTracker and IndexMap-backed SeqMap. build.sh keeps a function
pointer to the derived writer with serde_json::Serializer over a
borrowed Vec and PrettyFormatter. It uses the same dependencies and
release profile, including serde 1.0.229, serde_json 1.0.154, indexmap
2.7.1, opt-level 3, overflow checks and ThinLTO with 16 codegen units.
Two locked offline builds agree on the whole harness ELF, object bodies,
symbolic RELA fields and unwind records. The first target directory also
held earlier trials. The second was fresh. Separate replay across paths
compares symbol equality classes because local hashes can vary.

## Evidence

The earlier wave 3 census used two K2S fields and 71 padding bytes.
Here the fields are SeqMap<User, Vec<SubAccount>> and SeqMap<User, User>.
The second map is addressed at +0x48 in both matched writers. Key names
and order agree with the StrRead reader. Passing &self.0 to collect_seq
reproduces both writers and the complete map helpers. The iterator
control changes that expression back to self.0.iter(). It gives a 764-byte
writer and eight 1685/2461-byte collectors with no masked hits in .text.
This distinguishes compiled call boundaries on this build. It cannot
determine the original source spelling.

ELF VA ends are exclusive. Each compiled STT_FUNC has exactly two
masked hits. The four-byte fields are object PC32, PLT32 and GOTPCREL,
addend -4. All non-field bytes agree. After placement each complete
body has exactly one hit.

| Range | Object raw | Outside fields | Fields | Placed raw |
|---|---:|---:|---:|---:|
| 0x274c490..0x274c77c | 668 | 668 | 20 | 748 |
| 0x4d6e850..0x4d6eb3c | 678 | 668 | 20 | 748 |
| 0x2573ae0..0x257447d | 2319 | 2317 | 36 | 2461 |
| 0x504f720..0x50500bd | 2340 | 2317 | 36 | 2461 |
| 0x2522930..0x2522fc5 | 1595 | 1593 | 23 | 1685 |
| 0x5010cf0..0x5011385 | 1609 | 1593 | 23 | 1685 |

The registry already had 708 and 718 raw bytes after partial placement.
Both original census objects equal the typed writer before placement.
The new result adds 70 equal bytes across two existing windows.
The object array stores one instance per size. The placed array stores
six distinct physical intervals. records.json includes offsets, witness
edges, slots, target destinations, controls and placed frames.

## Placement inference

Zero all six regions before predicting bindings. This is replay of
hypotheses informed by inspection. No code bytes are copied into a
candidate. For each field write destination minus field VA minus four.

* The 201-byte sub_account_tracker wrappers 0x2ce5d40 and 0x56706c0
  call the two writers at 0x2ce5d9a and 0x567071a. They supply the
  key helper, reserve and panic references. SubAccount pretty writers
  0x274bc70 and 0x4d6e0f0 supply the address writer and map overflow
  references. Choose the nearest of eight adjacent key runs to their
  n references, giving 0x5f6d1a and 0x916947.
* AgentTracker writers 0x2897360 and 0x4d6f9c0 each reference one
  1685-byte collector for the second map. Their own 2461-byte collectors
  0x25523e0 and 0x504c670 give memcpy and sequence overflow references.
  Select the nearer of the two candidate first-map starts to each such
  sibling. The compiled first-map call at +1135 reaches SubAccount.
  The second map has two address calls. Two masked 1685-byte object
  symbols can look alike. Follow the writer's RELA symbol at +279.
* Check memcpy GLOB_DAT, three panic RELATIVE destinations, the object
  literals and five ser.rs path suffixes and line/column pairs. Path
  lengths and prefixes differ. No vtable binding is needed here.

Shifted starts, truncated objects, every shifted mask, all non-field
low-bit flips and each wrong operand fail their respective comparisons.
Crossing the regional assignments passes masking but gives no raw hit.
All six .text FDEs have no LSDA. Each 24-byte CIE and each 76/80-byte
FDE agrees after placing the CIE distance and initial PC.

## Limits

The 142-, 260-, 520- and 836-byte helpers agree outside their own
relocations in each region. Their placement is outside this comparison.
Data layout, shared linkage, complete ABI, transitive unwind and
component denominator remain open. No gate change. Next compare the
301-byte MessagePack tracker writers and their two collector families.
