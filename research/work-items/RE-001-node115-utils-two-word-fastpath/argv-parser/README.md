# RE-001 #3929 — argv cursor to clap parser

Foundation / node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 641568f6b86c66ee3fa8e0ca4625790792b39e39. MIT probe, clap
2.34.0 (MIT) from the existing locked offline registry cache.

## Reproduce

Change types: non-ui

Test results: Linux x86-64, rustc and cargo 1.95.0, Python 3.12,
Capstone 5.0.7 and binutils 2.42. From the root run

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/argv-parser
bash "$q/build.sh"
python3 -B "$q/check.py" >work/replay.log && cmp work/replay.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) contains both-build checks,
synthetic fixtures, target FDEs, bytes and resolved edges. Only the
new probe runs. The ArgsOs specialization is retained by a function
pointer. The synthetic calls use owned vectors. The build script
selects the pinned wave 5 clap subset and clap-alloc-roles lock,
ThinLTO, overflow checks and saved compiler objects.

## Evidence

The adjacent argv-handoff packet stopped at cursor advance. In ELF VAs
(text file offset VA minus 4096), 0x165decc passes the args_os result
to 0x165dfb0. Two cases in the AppFlags jump table at 0x46d124
test bits 36 (Propagated) and 14 (NoBinaryName). The first clear
case calls three already placed parser methods then sets bit 36.
The second set case skips consumption. On a present first item the
slash predicate initializes path state. The slot at 0x64e0938 resolves
to Components::next_back. Tag 9 selects the normal component and
0x64dfca8 validates its copy. The registry uses the equivalent
from_utf8_mut representative while the fresh caller names from_utf8.
A valid component and absent name (high-bit sentinel at +56) permit
the owned triple write at +56/+64/+72. At 0x165e245 the iterator
joins the peekable state passed to 0x1630c90 at 0x165e26b.

## Implementation and comparison

The inferred source is clap src/app/mod.rs lines 1603–1646.
The replay checks six previously placed full callees, all 17 ordered
call roles through parser entry and distinct adjacent swap controls.
One extra compiler FnOnce call is reported separately. No masks or
byte registration. The independent Unix projection agrees with clap
on both remaining arguments and name in 48/48 cases, including an
invalid directory with valid leaf and the reverse.

## Results and limitations

Both fresh builds give 1708 versus 1379 bytes for the consumer and
17994 versus 17970 for the parser. These remain unmatched. The
role comparison covers a linear instruction range including error
branches, without asserting that one execution visits every site.
No full gate. Next resolve the parser's parse_opt call and data fields.
