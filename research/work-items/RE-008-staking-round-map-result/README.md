# RE-008 #3928 · Round map Result cleanup at 0x2dee470

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs. The [round-set visitor](../RE-001-node115-round-sets-27e8f70/)
established the pair path. This comparison follows cleanup from the
same reader using the [staking profile builds](../RE-008-staking-json-validator-profiles/).

## Observed

At 0x1f4a843 and 0x1f4a902 the loads identify round_to_val and
initial_round. Two E8 sites at 0x1f4a654 and 0x1f4a8a5 call
[0x2d672f0,0x2d679ff). Its four E8 sites at 0x2d679bf, 0x2d679ce,
0x2d679dd and 0x2d679ec call [0x2dee470,0x2dee59c). The latter FDE
at 0x11ace70 references CIE 0x103d604 and LSDA 0x284f80.

* Overflow of the negation of the first word selects the tree path
  at 0x2dee4cb. The tree iterator drop is at 0x2483b90.
* The next test selects 0x8000000000000001 for a boxed error. The
  inner tag 1 leads to 0x2df7230 with the address of the payload.
  The outer allocation size is 40 at 0x2dee553.
* The remaining path calls 0x24ffd40 at 0x2dee50c. Nonzero capacity
  is multiplied by 32 at 0x2dee51a for the ring buffer deallocation.

## Interpretation and comparison

The emitted drop_in_place specialization is for a serde_json Result
of L1Map of Round to BTreeSet of CSigner. The model explains the
32-byte rows. The earlier visitor used User. Other transparent key
types can give identical destruction code. This does not establish
a unique source name.

Two rustc 1.95.0 ThinLTO builds yield identical 300-byte objects.
One of the 132 same-length FDEs matches. Raw equality is 274/300,
with 272/272 outside four PLT32 and three GOTPCREL fields. Applying
the observed destinations reproduces all 300 bytes. The GOT fields
share 0x64df4a0 pointing to 0x635de30. The final call to 0x63f0a50
uses the unwind PLT through 0x64ee178. The three Rust helpers match
outside their own fields for 632, 905 and 209 bytes. All four CIE
and FDE comparisons use observed placements. Exception tables agree
without masking, including 28 bytes for the Result drop.

census.json retains the call bytes, relocation records, helper code
and frame records. bodies.bin is the complete unplaced compiler
output for this drop. Only this rust-core dependency window gets
credit. The verifier rejects shifted starts, truncation, removing any
mask field and changing one bit at each byte after placement. Only
mutations inside fields survive the masked check.

## Offline replay

Use the two builds above with Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. Static analysis only.

~~~sh
p=research/work-items/RE-008-staking-round-map-result
python3 -B "$p/verify.py" work/json5/{aa73,ab73} >work/round-result.log
cmp "$p/offline.log" work/round-result.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dee470 --stop-address=0x2dee59c artifacts/node/115/hl-node
~~~

Use --write to regenerate the census and object. Run
`python3 -B "$p/register.py"` and `make catalogue` to register.
Open work includes the map parent, transitive helper placements,
allocator and unwind endpoints, and independent whole-image linking.
No acceptance gate changes.
