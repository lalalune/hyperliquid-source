# RE-005 #3912 · User in two MessagePack sequence visitors

Action-wire, Linux x86-64 node #115, ELF virtual addresses, decimal offsets.
Static input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7e579f4337, with the [Address](../RE-005-action-address-24257f0/)
and [expected value](../RE-005-action-expected-180f630/) packets.
No captured executable or Rust probe ran.

## Evidence

The existing RE-010 decoder uses Address at both sites. Its object code
outside relocation operands agrees with both target callers. However,
the corresponding Address reader at 0x24257f0 fails to predict the
operands at 0x1841ce0 +196 and 0x186b850 +85. Does using the existing
vote_global::User wrapper instead reproduce those edges?

[build.sh](build.sh) copies the locked RE-010 harness and decoder into
an empty scratch directory and changes only outcome::SetSubDeployerInput.user,
the now unused import and vote_global::SetBole::TestnetAction.u. The two
callers retain their entire unlinked body and relocation coordinates.
The PLT32 operands now name the same User deserializer within each
object alternative. The [log](offline.log) preserves full symbol names
and object hashes. [user.py](user.py) follows definitions by full name
and binding, then the reader's PC32 at +35 to a 32-byte vtable and
the ABS64 at +24 to a local Expected::fmt. That function's +14 PC32
addresses the compiled 17 bytes `tuple struct User`.

All 85 matching 114-byte FDEs in [0x1400000,0x2624460) were checked.
Only 0x24a5980 satisfies the vtable layout, method code, length and
literal tests. The #115 table is 0x6430710, the RELATIVE method addend
is 0x24a7e30 and its literal is at 0x7c80ab. The two calls to this
reader agree. Substituting either Address or CValidator (0x241e100)
fails at each site. The type evidence comes from error formatting.
It does not settle the successful decoding path, the third field's
nullability or the type of every 20-byte value.

## Implementation and comparison

[objects.json](objects.json) retains the first build's unlinked bodies,
relocation lists and frame bytes. [comparison.json](comparison.json)
records the observations, each residual mask and the predictions.

| FDE interval | Role | Unlinked equal | Fixed equal | Diagnostic equal | Open offsets |
| --- | --- | ---: | ---: | ---: | --- |
| 0x1841ce0–0x1841e9c | SetSubDeployerInput | 395/444 | 392/392 | 441 | 87 |
| 0x186b850–0x186b9e0 | SetBole::TestnetAction | 365/400 | 364/364 | 396 | 266 |
| 0x24a5980–0x24a59f2 | User rejection | 95/114 | 94/94 | 114 | none |
| 0x24a7e30–0x24a7e49 | Expected::fmt | 21/25 | 21/21 | 25 | none |
| 0x18be120–0x18be1ba | rmp_serde error construction | 138/154 | 138/138 | 138 | 31, 50, 73, 150 |

All five unmodified bodies qualify outside four-byte compiler fields.
Zero agree raw, 1,014/1,137 bytes agree directly and all 1,009 fixed
bytes agree. Diagnostic placement reaches 1,114/1,137 with two full
matches. No registration, reused-body credit or gate change.

The 65 other matching readers at or above 0x2400000 unanimously use
0x64dfed0, 0x2d49fb0, 0x44f07a and 0x18be120 at +57/+79/+91/+101.
The format bytes match the compiled invalid-type template. Three
error constructors qualify, including 0x14a9620 and 0x1741ff0.
Only the local peers select 0x18be120. These are placement predictions.
The two Display implementations, formatter dispatch and the four
constructor GOT destinations remain open. Their positions do not
prove independent definition identity.

The callers' error slices are unique in the earlier packet's 0x3000-byte
range above 0x641ce90. Check the Expected table, panic path suffix,
line and column. Excluding both callers, the earlier sequence group
has 66 invalid_length, 12 bool and 53 overflow references with a single
destination per symbol and relocation kind. These are peer votes based
on the RE-010 short symbols. No helper outside the lane is claimed.
Both remaining call destinations, 0x275c470 and 0x291dc30, lie outside
the lane. Every placement rejects a change to the first byte and to
each newly predicted field.

## Reproduce

From the repository root, with pinned Rust 1.95.0 and the vendored
dependencies, run the following offline. The direct binary uses 24
codegen units, ThinLTO, opt-level 3, overflow checks and save-temps.

~~~sh
p=research/work-items/RE-005-action-user-1841ce0
for d in work/user-first work/user-second; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/user.py" --objects "$d/target"
done
python3 -B "$p/user.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~

An initial comparison of the two extraction files failed on FDE
positions and CIE back-pointers. Different scratch paths change Rust
symbol hashes and section ordering. Each build now independently
validates the original CIE distance before placing both frames and
requiring exact target bytes. The extraction comparison omits only
the two record offsets and the four-byte CIE distance at FDE +4.
All ten frame observations per build (two alternatives per function)
agree after placement. No LSDA is present. Neither text nor its
relocation records are normalized across builds. Next distinguish
the serde_json error drops at 0x25f9cc0 and 0x2437610 by their nested
calls and unwind paths.
