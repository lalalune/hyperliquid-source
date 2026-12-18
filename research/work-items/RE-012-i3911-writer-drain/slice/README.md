# RE-012 #3911 | Which bounds diagnostic can the report writer select?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Source base 44826d7254 with the connected
[lossy formatter](../lossy/) and [environment](../environment/) links.

## Observations and inference

At 0x1533ded the cold write loop calls r13. The load at 0x1533dd0
uses slot 0x64dffc0, the write import in the [drop replay](../drop/).
The next instructions
compare rax against all ones and zero, then subtract rax from a copy
of r14. The borrow at 0x1533e01 selects 0x1533e5f. There rcx receives
the Location at 0x64004a0 (std/src/io/mod.rs 1881:36). The tuple
in rdi, rsi, rdx is (rax, r14, r14). The final displacement at
0x1533d60 +273 points to 0x64df570 → [0x16817e0,0x16818a8).
The initial unsigned comparison at +8 branches past the first
diagnostic if rdi <= rdx. The incoming borrow therefore forces
the first template, at 0x447d95, for a returned count greater than
the remaining length after the two sentinel checks. An exact count
continues through the ordinary advance path. This describes the
static guard. It establishes no over-return by a real write operation.

The initializer's two memchr Locations feed the same slot. The
string failure uses a different slot shared with 0x1686e50.
The caller still has unequal extents (2,364 and 2,448). Compare
the following individual fields without scoring the caller.

| Target field in 0x1568de0 | Source field | Observation |
| --- | --- | --- |
| +2155, +2167 | +2207, +2219 | 0x6407ac8 and 0x6407ae0, core/src/slice/memchr.rs 160:9 and 132:30 |
| +2173 | +2225 | 0x64df570 → 0x16817e0 |
| +2219 | +2271 | 0x63fe390, base/src/build_mode.rs 30:26 vs base-3911/build_mode.rs 56:26 |
| +2237 | +2289 | 0x64df670 → 0x16806c0 → 0x64e1f00 → 0x16806d0 |

The string runtime at [0x16806d0,0x1680b70) references five templates
for reversed bounds, start/end outside the string and start/end within
a character. Both boundary branches reference the range Debug callback
0x16891d0 and the char callback 0x1689b70. The latter directly calls
0x167d1f0 from the earlier formatter. The range formatter delegates
both endpoints to 0x1688ef0. That body and the integer formatter
0x1689420 share the 200 decimal digit-pair bytes at 0x46ea12 and
0x64dfa00 → 0x167e9d0. All five string branches share the message
callback 0x1687590. All eight templates lead to 0x64df6b8 → 0x1680e80.

## Comparison

[check.py](check.py) replays the connected writer with these extra
dependencies. It compares the eight packed templates and decimal
table from independent expressions and verifies shared bindings.
The earlier [RE-002 comparison](../../RE-002-node115-str-slice-diagnostics-source/)
covers a standalone build. No new ownership or registration is claimed.

[records.json](records.json) retains paired bytes, operands, symbol
names, data, CFI, guarded cases and indirect calls. The six distinct
linked symbol and FDE comparisons have 2,111/2,283 bytes equal raw
and 2,091/2,091 outside 48 four-byte PC32, GOTPCREL or PLT32 fields.
Zero are raw equal. All six CFI comparisons agree, none has an LSDA.
[offline.log](offline.log) lists target VA, source VA, extent,
raw equal, equal outside fields and field count. The checker perturbs
each native displacement and both ends of each compiled body. It
checks the guard bytes in both images and rejects changing either
unsigned branch to its inclusive or exclusive counterpart. The 19
modeled cases include one-byte and signed-maximum remaining lengths,
equality, over-return, zero and all ones. These controls do not run
the capture or establish runtime behavior.

## Reproduce and limits

From repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, GNU binutils 2.42, rustc 1.95.0 and LLVM 22.1.2. Prepare the
[directory prerequisites](../directory/) first. The locked offline
report driver uses ThinLTO 140/0.6 with overflow checks, opt-level 3
and emitted relocation sections. No driver execution.

~~~sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1533d60 --stop-address=0x1533e75 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x16817e0 --stop-address=0x16818a8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x16806d0 --stop-address=0x1680b70 artifacts/node/115/hl-node
python3 -B "$p/environment/build.py"
for d in lossy slice; do
    python3 -B "$p/$d/check.py" > "work/$d-3911.log"
    diff -u "$p/$d/offline.log" "work/$d-3911.log"
    (cd "$p/$d" && sha256sum -c MANIFEST.sha256)
done
~~~

Remaining gaps include the concrete output vtable methods, panic
runtime, argument initializer and directory tag differences, earlier
split literal and CFI padding, full transport and ELF identity.
No gate change. Next compare the panic handoff beyond 0x1680e80
through slot 0x64e1f30.
