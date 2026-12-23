# RE-005 #3912 · Can trailingStop px return an error to the pretty writer?

Action-wire, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Static ELF VAs only.

## Evidence and conclusion

The parent packet records a conditional at 0x46d44f8. This replay rules
out its taken edge to 0x46d4826 after a normal return. The nonzero tag
arm passes px at 0x7da64f with length two and the string pair from
+0x10/+0x18 to 0x4598b80. In that FDE [0x4598b80,0x4598f51) the only
ret at 0x4598e14 receives zero from xor eax,eax at 0x4598e04. Both
successors of each conditional are explored, invalidating known zero on
calls and RAX alias writes. All 245 decoded instructions are visited.
The parent tests RAX and proceeds to 0x46d474b before activationPx.

Depth at serializer +0x18 equal to u64::MAX takes 0x4598f44 before
any output or serializer store in this helper. Other depths increment,
including MAX-1 to MAX. The normal path restores depth at 0x4598d2a.
The overflow path passes the location at 0x6493878 (serde_json/src/ser.rs
line 2022 column 9) to the terminal call via 0x64df520. Its target
0x1681da0 references the addition overflow message. This assumes the
panic call does not return and other calls respect the ABI. Partial
writes by the parent, allocation failure and unwinding remain open.

## Comparison and replay

From root with Python 3.12.3, Capstone 5.0.7 and GNU readelf 2.42:

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop/px-return
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
```

The log includes raw instructions, FDE identities and five rejected edits
to the depth bound, zeroing, control flow, escape call and panic location.
The last two survive the original relocation mask. The archived RE-010
alt-action-serializers Rust object slice at offset 261257 matches 911/977
raw and 909/909 outside 17 four-byte relocations. Replay checks all 17
against decoded operands, including eleven reserve calls, two escapes,
two memcpy loads, the location and panic slot. The archived data referent
is unnamed. Its source identity and exact panic symbol alias are unresolved.
No new builds, runtime tests, whole ELF claim or additional registration.
Controller can associate existing node115-alt-action-serialize-4598b80
with caller 0x46d44f0. The parent at 0x46d4190 remains unmatched.
Next check the six key calls for equivalent error reachability.
