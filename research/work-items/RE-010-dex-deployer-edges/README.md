# RE-010 #3920 · Place the two remaining Hip3Deployer paths

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. No progress gate requested.

## Evidence

The [deployer pair](../RE-001-node115-deployer-pair/) registered the low
reader and helper, recording the other two paths as qualified comparisons.
Here the question is whether evidence outside the four remaining bodies
can supply **every** operand for both placements. The replay derives all
16 before comparing the placed Rust code with those bodies. The original
observations informed the choice of witnesses and the address ordering.
This is a reproducible placement test on a known binary.

| Caller instruction | Interval | Raw object | Outside RELA | After placement |
| --- | --- | ---: | ---: | ---: |
| 0x339bab5 | 0x449fd20..0x449fd31 | 9/17 | 9/9 | 17/17 |
| 0x373f6a5 | 0x2f59670..0x2f59a60 | 985/1008 | 984/984 | 1008/1008 |
| 0x49be462 | 0x549e040..0x549e051 | 9/17 | 9/9 | 17/17 |
| 0x597caa4 | 0x47b46f0..0x47b4ae0 | 986/1008 | 984/984 | 1008/1008 |

The Hip3Schema calls are in 0x339a0a0 and 0x49bca60. Each 17-byte
function passes the 12-byte name Hip3Deployer and jumps to the shared
reader. The separate calls in 0x373f550 and 0x597c960 pass the 15-byte
OutcomeDeployer name and give the two destinations independently.
The field at +13 in each object names that build's nested reader.

* The name addresses 0x7d29d4 and 0x929cbf follow max_n_users_with_positions.
  Select the second and third of three such pools in VA order.
* Two nearby 773-byte collection readers at 0x2f58400 and 0x47b2cd0
  each supply three references to one error object. Check its RELATIVE
  pointer, 27 message bytes and both trailing words against the build.
  These predict +399, +454 and +531.
* The object table supplies 18 local label offsets. Search aligned words
  in .rodata for the unique table resolving to these offsets relative
  to each helper. This gives 0x64afa8 and 0x7e9cd8 at +502.
* At +834, filter 114-byte FDEs by the compiled signed visitor, its
  Expected vtable and the referenced method's 20-byte description.
  The second and third compatible visitors are 0x41e08c0 and 0x57bab40.
  Their methods are 0x4229310 and 0x57d1b50. Unsigned alternatives
  with the same description fail the instruction comparison.
* At +116 use the closest 2,078-byte FDE to each reader. The extent
  comes from the earlier HexBytes comparisons. This predicts 0x32e36c0
  and 0x4981a70. Nearness is a placement hypothesis. The local Rust
  bodies are still 2,083 bytes and cannot establish helper identity.

## Reproduce

Use Linux x86-64, Python 3 with pyelftools 0.33, rustc 1.95.0
(59807616e), LLVM 22.1.2. From the repository root at this change run

~~~sh
p=research/work-items/RE-010-dex-deployer-edges
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/deployer-edges.log
cmp "$p/offline.log" work/deployer-edges.log
~~~

The [driver](census.py) calls the original MIT [build script](../RE-001-node115-deployer-pair/build.sh)
at 46381636e5. It copies batch 12 (tree b696ee2c9d9db3ca82aa5130c20da2f12bbe4c9d)
and batch 9 (437c51da16925bdcc80a4bc13f6729087b51082e)
into work/ and uses the prior User wrapper experiment in dex.rs.
Both builds use their own locked release profile, offline Cargo with
four jobs, checked overflow, ThinLTO, v0 names and save-temps. Batch 9
uses import limit 70. No captured code or probe runs. Use --write to
regenerate [census.json](census.json) and [bodies.bin](bodies.bin).

## Implementation and limits

The census keeps both unlinked sections per build, frame records,
witnesses and individual PC32 and PLT32 fields. LLVM private numeric
suffixes are stripped from reported relocation names. Each field is
four bytes with addend -4. Placement uses S + A - P. No target
instruction bytes are copied. Each STT_FUNC covers its entire FDE.
CIE and CFI comparisons allow trailing zero padding. No LSDA is present.
Omitting each field or flipping the entry breaks qualification. Moving
each destination by one breaks placement. Cross-pool name and signed
visitor swaps still pass masking and fail the full comparison.

Two unlinked shapes give four distinct placed hashes, measured once per
nonoverlapping target. Only 34 bytes are first-party. The other 2,016
belong to vendored rmp-serde. No second credit for the lower pair,
aliases, callers, signed visitors or hex readers. Method implementations
and transitive callees are only partially checked. Original names, build
graph, whole ELF and runtime equivalence remain open. Next isolate the
five-byte HexBytes extent difference within the same link.
