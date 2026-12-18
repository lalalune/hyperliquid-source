# RE-010 #3925 | SubAccount MessagePack writer placement

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9167f365fb with registry predecessors from 3a5518c7df.
Can the two SubAccount writers be placed with both bodies withheld?
Only the entries in fp-vaults for these two .text FDEs change.
The earlier RE-001-node115-l1-subaccount-writers candidates are retained.
Static analysis only. No gate change.

## Reproduce

From the repo root on x86-64 Linux with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7,
choose a fresh work directory. No test or captured executable is run.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-sub-rmp
for dir in "$p" research/work-items/RE-001-i3925-lower-subaccount-address-ser; do
  (cd "$dir" && sha256sum -c MANIFEST.sha256)
done
bash "$p/build.sh" work/v24build
python3 "$p/check.py" work/v24build >work/v24build/replay.log
cmp "$p/offline.log" work/v24build/replay.log
```

The MIT lower-subaccount-address-ser harness supplies the locked build
and the independent derive through line 36 of src/main.rs. emit.rs keeps
both owned and borrowed Vec serializer instantiations available via
black_box. Stock serde 1.0.229, ThinLTO, 16 CGUs, overflow checks,
opt-level 3. The build marks serialize_newtype_struct out of line in a
temporary rmp-serde 1.3.0 copy. The inline variant leaves rmp 0.8.15
unchanged. The outline variant additionally keeps write_map_len,
write_array_len and write_str out of line in a temporary copy. These
are codegen probes. The original attributes and writer types are unknown.
In particular, +11 is consistent with both a borrowed Vec here and
the earlier FallibleWriter. The two probes agree with the two prior
unplaced object bodies byte for byte despite differing source contexts.

## Observations

All addresses are ELF VAs with exclusive ends. The decoder checks all
instructions in the collector and reference functions. The collector
0x2248b10..0x2249947 has five direct calls to the first writer and
three to the second. offline.log lists each call. Both writers have
a matching STT_FUNC and FDE size in two independent build directories.

| Writer | Object raw | Equal outside RELA | PC32 / PLT32 | Placed raw |
| --- | ---: | ---: | ---: | ---: |
| 0x274bfc0..0x274c26e | 638 | 638/638 | 2 / 10 | 686/686 |
| 0x274c270..0x274c3fb | 343 | 343/343 | 5 / 8 | 395/395 |

With both writers erased, 0x2755c50 supplies Address and the unique
650, 219 and 142-byte call targets for the owned path. At 0x2755900
the other path has a 1184-byte string writer, a 219-byte newtype,
the same seven-byte Address literal and two repeats of the map/array
length pair. Their order is an inference checked against both placed
calls. The pretty JSON record at 0x274bc70 supplies the n, s and m
literal addresses. records.json stores each reference site, inferred
binding, object field, raw hash and result. No target writer displacement
is used during placement. For each four-byte zero RELA field the code
writes destination minus field VA minus four. Both complete placed
bodies occur once without masks. The 24-byte CIE and 76-byte FDE agree
after rebasing only the backlink and initial PC. Neither FDE has LSDA.

Both build pairs agree including symbols and frames. Cross-checkout
record replay ignores symbol hashes and unplaced frame coordinates.
Object and placed binaries are concatenated in table order. Use
`--write` to refresh those records, `--register` for the shard-aware
replacement, then `make catalogue`.

## Controls and limits

The alternative 761-byte writer has no masked hit. The second 395-byte
writer with config offset 27 differs at 35, 123, 184 and 254.
Each wrong placement, shifted start, truncation, shifted relocation
and one bit flip at every non-relocation byte is rejected.
The 142-byte reserve helper agrees outside relocations. The local
newtypes are 217 versus 219 bytes with two direct hex calls in place
of indirect calls. Length writers are 294 versus 713 and the string
writers are 532 versus 650 and 539 versus 1184. The prior packet
has separate matches for newtypes and lengths. These comparisons
do not establish a common build, transitive helper or GOT closure,
behavior, or a full component denominator. No vtable operands occur
in these writers. Next compare the collector's two config branches
against a build retaining both writer shapes.
