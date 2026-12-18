# RE-005 #3912 · TrailingStopOrder pretty JSON at 0x46d4190

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e1cf747173, rechecked on 4ddc99e94e. Static only. The question
is how the tagged pretty writer handles retracement and optional activation,
and which instructions still differ from independently compiled Rust.
One unmatched extent, zero raw-equal or relocation-qualified windows.
No gate requested.

## Evidence

Addresses are ELF VAs. The .text FDE at 0x36aef70 adds eight to the payload
pointer and prepares four slices before calling 0x46d4190 at 0x36b1558.
They read Action, TrailingStopOrder, type and trailingStop. The node FDE
covers [0x46d4190, 0x46d4bfb). Its +40 call to 0x471ba50 passes the
23-byte name TrailingStopOrderAction and a count of six. The following
offsets are decimal, relative to that start. Payload offsets are hex.

| Key | Key call to 0x4713ba0 | Observed payload use |
| --- | ---: | --- |
| asset | 120 | dword +0x50 loaded at +101, decimal writer 0x46ef430 at +191 |
| isBuy | 273 | byte +0x54 loaded at +253, low bit selects boolean text |
| sz | 443 | pointer and length at +0x28/+0x30, escaped at +546 |
| reduceOnly | 603 | byte +0x55 loaded at +583, low bit selects boolean text |
| retracement | 773 | first byte compared with zero at +834 |
| activationPx | 1487 | word +0x38 tested after writing the key and colon |

At +839 zero branches to +883. This path writes an indented object with the
three-byte key pct and a string. It escapes the key at +1123 and the value
at +1243. The other path loads +0x10/+0x18 and calls 0x4598b80 with px
and length two at +864. A nonzero return branches to +1686. Success joins
at +1467. The final field uses `xor eax,eax`, `cmp rax,[r13+0x38]`, then
`jno`. Only 0x8000000000000000 overflows signed subtraction from zero,
reaching the literal null store at +1583. The other edge reaches +1596,
loads +0x40/+0x48 and escapes the string at +1638. Both reach struct
end at +1679. This writer emits the key even for a missing activation.

## Implementation and comparison

[driver.rs](driver.rs) models the two retracement choices as a Boolean and
a string, the final field as an optional string with a direct serialization
adapter, and the side and reduction flags as bytes. These are layout
inferences for valid inputs. Original field types, malformed tag behavior,
numeric validation and decoding remain unknown. Extra retains dynamic
names and lengths. The probe roots end, a second reserve element type and
the outlined variant writer. [profile.py](profile.py) specializes the
[borrowed writer profile](../RE-005-i3912-pretty-force-epoch/profile.py)
in temporary source copies, including a shared writer borrow for opening
the object and key, indentation guards and inline choices. No vendor edits.
The build uses the existing RE-010 rmp0814 harness lock, two codegen
units, checked overflow, ThinLTO and an inline hint threshold of 225.
These choices do not establish the original build settings.

Two clean builds reproduce [bodies.bin](bodies.bin), the full 2,670-byte
object section, and [census.json](census.json), including the linked
symbol, both callers, FDEs and all 61 reference pairs. The node has
2,667 bytes. There is no shared mask, truncation, aligned score or byte
credit. The CIE and CFI instructions agree. FDE ranges differ and neither
body has an LSDA. The direct borrowed Option control happens to be 2,667
bytes but loads the writer before the activation test at +1548.

The diagnostic decodes 634 instructions on each side. It checks all 83
local branch destinations across the identified block differences and
records the ten residual instructions explicitly. At +1080 the node loads
capacity into rsi and compares it with length in r12 before the opening
quote of pct. The build compares memory directly and moves r12 to rsi
at +2294 only on the full-buffer edge. Those arguments coincide on that
edge. The build reloads rbx and rbp before the opening quote. The node
reloads them after escaping the key. A five-byte alignment NOP in the
build corresponds to two bytes at node +1358. The exact spill and
capacity-load placement remains unresolved.

The operand records resolve direct calls, GOT targets, diagnostic paths
and locations, ten literals and three memcpy references. The two register
calls at +1032 and +1384 use the same GLOB_DAT slot as +236. No vtable
dispatch was seen here. Five of eleven distinct function destinations
agree outside their own relocations, including 0x46708b0. Decimal output
differs at helper offsets 276 and 277. Struct start, key, px, reserve and
end have unequal extents. The error constructor's exception data, nested
relocations, diagnostic line differences, linked addresses and whole ELF
remain open. No helper or twin is counted. Next isolate the capacity
value carried across the first indentation loop into the quote reserve.

## Reproduce

From the repository root on Linux x86-64 with the locked crates cached,
rustc and cargo 1.95.0, binutils 2.42, Python 3.12, pyelftools 0.33 and
Capstone 5.0.7. Use fresh directories. Neither ELF is executed.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/lane29/a1
bash "$d/build.sh" work/lane29/b1
python3 -B "$d/census.py" --builds work/lane29/a1 work/lane29/b1
python3 -B "$d/census.py"
```

[offline.log](offline.log) records both builds, the comparison, signed
boundary cases, instruction and displacement mutations and unequal-length
rejections. For regeneration use the same two-build command with
`--write` before updating the manifest. Registration used
`python3 -B "$d/register.py"` and `make catalogue` on the unregistered base.
