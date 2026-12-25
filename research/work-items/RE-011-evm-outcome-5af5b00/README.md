# RE-011 #3918 | Compact JSON for precompile results at 0x5af5b00

Component evm, Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference aefe718388. Can a Rust serializer reproduce the complete
result envelope identified in RE-011-i3918-evm-rebuild-json-outcome
without depending on the rejected const-hex 1.20 build?

## Evidence

ELF VAs with exclusive ends. Calls at 0x50561f8 and 0x5056317 in
0x5056020..0x505651c both reach 0x5af5b00..0x5af5ed6. census.py
checks these direct callers. The earlier packet preserves the E8 census
and instruction listing. Here one unique FDE and the post-ThinLTO
STT_FUNC both span 982 bytes. The CFI programs agree and there is no
LSDA. census.json records target hex, raw differences, symbols, operand
offsets, decoded destinations, data and unwind evidence. bodies.bin is
the unchanged object text.

The dispatch loads the word at +0 and indexes the four signed words at
0x93d270. For each entry the PC32 object addend minus the entry offset
gives the same instruction offset as the target table-relative address.

| Tag | Arm | Entry | Name bytes |
| --- | --- | --- | --- |
| 0 | Ok | 0x5af5b1e | 0x93e72e |
| 1 | OutOfGas | 0x5af5cd7 | 0x4591f8 |
| 2 | Error | 0x5af5c7d | 0x93e730 |
| 3 | UnexpectedError | 0x5af5caa | 0x93e735 |

The Ok arm writes the gas_used entry from +8 and the bytes entry
from +16, in that order. The three unit variants converge on a shared
string contents call at 0x5af5d05. The invariant failures use slot
0x64df730 resolving to 0x1680e60. The two Location records at
0x64bcc80 and 0x64bcc98 agree with ser.rs lines 747 and 768, column 42.
The check follows both ABS64 object references including their addends
and the target RELATIVE pointers to the full 59-byte path.
The object stores this path after the NUL-terminated main.rs path.
Keep the relative temporary directory length shown below to reproduce
the raw data addend of 26. With work/outcome.nKFpkN that addend was
34 and the resolved path and both text bodies stayed identical.

## Implementation and comparison

The MIT model in outcome.rs uses a derived enum. It reuses the
RE-011-evm-wire-json-5b61290 locked harness, serde_json 1.0.154,
serde 1.0.229 and its borrowed Data adapter. The latter formats
hex in Rust. It models the bytes field at the boundary and does
not establish its underlying owner or original encoder.

With three codegen units the ordinary to_vec model produced 970 bytes.
The earlier archive Buf wrapper also produced 970, with different
instructions. At 0x5af5b38 the writer appends a brace and reloads
length, while the quote at 0x5af5b57 increments a register. JsonBuffer
models structural punctuation as a single-byte append and strings as
a slice append. It records the slice position after reserve. Saving it
before reserve gave 983 bytes. These choices are compiler experiments.
The single-byte fast path also handles other JSON punctuation. Its use
outside this envelope is unverified.

Two fresh builds give one relocation-qualified comparison, 874/982
raw equal and 870/870 equal outside 28 disjoint four-byte RELA fields
(15 PLT32, 11 PC32, 2 GOTPCREL, addends -4). No other text masks.
The check resolves each exact symbol to one destination and conversely,
then strips numeric ThinLTO promotion suffixes for report stability.
Swapped table arms fail. Changing UnexpectedError to UnexpectedErroX
leaves the code identical but fails at 0x93e735. offline.log includes
the short, long, shifted, omitted-field and every unmasked byte flip
checks. tests.log covers the four tags, empty and nonempty payloads,
gas limits, growth boundaries and all byte values in the Rust model.

## Enclosing sequence

The calls at 0x505683a and 0x50568ad in 0x5056520..0x5056bda
reach the sequence specialization at 0x5056020..0x505651c.
It copies 72 bytes of iterator state. A leading 2 selects the two
ranges at +8 and +24. The other branch reads a count at +64.
The first path advances 88 bytes and selects the second element at
+40 (0x5056100 and 0x5056109). The tree path calls 0x5140430.
Input calls at 0x50561c5 and 0x50562e0 reach 0x5af51a0. Both result
calls reach the envelope above.

pairs.rs models these paths as a VecDeque iterator and a BTreeMap
iterator yielding reference pairs. The ordinary to_vec build gives
1226/1276 raw, 1208/1208 outside 17 PLT32 fields with addend -4.
The JsonBuffer build gave 1268 bytes here. Widening input gas to u128
preserves the extent but fails at 18 unmasked offsets starting at +85.
The pair test checks layout, empty paths, a wrapped deque and tree order.
The 556-byte tree next helper compares equal outside four fields as
a control only. In the sequence build the input writer measures 268/278,
the result writer 970/982 and reserve 127/142 (object/target lengths).
The outer caller and all helpers are excluded from additional credit.

Across the two profiles, two relocation-qualified bodies total
2100/2258 raw and 2078/2078 outside 45 fields. Only the result writer
is first-party. The enclosing collect_seq belongs to serde and its
dependency tag excludes it from first-party counts. There is no
jointly matching build or inference of original source paths.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. From the repository root
with the locked dependencies cached, run the following offline.
The parent build remaps the serde_json path and uses two units.
build.sh uses those dependencies for the three-unit probe at opt-level
3 with overflow checks, v0 symbols and ThinLTO.

```sh
P=research/work-items/RE-011-evm-outcome-5af5b00
B=research/work-items/RE-011-evm-wire-json-5b61290
D=$(mktemp -d work/XXXXXX)
(cd "$P" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    bash "$B/build.sh" "$D/compact-$n" compact 2
    bash "$P/build.sh" "$D/compact-$n" "$D/out-$n"
    bash "$P/build-loop.sh" "$D/compact-$n" "$D/new-$n"
done
bash "$P/build.sh" "$D/compact-a" "$D/negative" renamed
bash "$P/build-loop.sh" "$D/compact-a" "$D/new-wide" wide
bash "$P/build-loop.sh" "$D/compact-b" "$D/new-test" test
for n in a b; do
    python3 -B "$P/census.py" "$D" "$n" > "$D/$n.log"
    cmp "$P/offline.log" "$D/$n.log"
done
bash "$P/build.sh" "$D/compact-a" "$D/test" test
objdump -d -Mintel --start-address=0x5af5b00 --stop-address=0x5af5ed6 artifacts/node/115/hl-node
```

For initial registration use --write on the first census, then
python3 -B "$P/register.py" and make catalogue.

## Limits

Four direct helpers have different extents in this build. In object
and target bytes respectively they are string contents 866/552 at
0x50a3510, gas entry 596/492 at 0x5077210, bytes entry 386/392 at
0x507a4c0 and reserve 127/142 at 0x5963a10. Their other registered
comparisons receive no additional credit. CIE placement, external
panic code, full caller closure, transitive data and vtables, final
link and the EVM denominator remain open. Static analysis only.
No gate request. Next compare the outer writer at 0x5056520 with both
iterator paths and the enclosing address keys.
