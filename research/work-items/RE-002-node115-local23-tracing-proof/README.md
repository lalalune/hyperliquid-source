# RE-002 #3929 · tracing at the Hyper upgrade handoff

Component vendored-crates, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `60f37a3dbb139b1a97a439870818732b3143ad35`.
Only this packet changes. All addresses are ELF virtual addresses.

Which input values remain live for cleanup while the upgrade caller emits
its tracing event, and which vendored macro explains its field ABI?
[Prior value evidence](../RE-002-i3929-elf-tracing-value/README.md)
identified Pending::fulfill and its message vtable. This check independently
reads the caller, dynamic relocations, FDE and LSDA from the node. It adds
the exception edges and the stack graph at dispatch. No new body credit.

## Observations

FDE 0x11b8730 covers [0x2e8c660,0x2e8c80e). After the normal return at
+0x68 the CFI restores CFA = RSP+208 at +0x69, with RBX, R14 and RIP
saved at CFA−24, −16 and −8. The LSDA at 0x28d664 gives these half-open
offsets in decimal. All ten call instructions fit wholly in their rows.

| Range | Calls by destination | Landing pad and action |
|---|---|---|
| 0–134 | 0x2e889f0, 0x2e8b7a0 | none |
| 134–393 | 0x5cffdc0, 0x5d004c0, 0x5d000d0, 0x1680bd0 | 0x2e8c7eb, cleanup (0) |
| 398–416 | 0x2e8b940, 0x2e8b700 | 0x2e8c808, action 1 |
| 416–430 | 0x63f0a50, 0x1680cab | none |

The second row covers enabled, dispatch, registration and the zero-field
expect failure in address order. The pad saves the exception from RAX
in R14. Assuming the x86-64 callee-save convention, RBX still holds the
incoming RSI on the tracing branch. The first cleanup receives that pointer.
The second receives the address of the incoming RDI spill at RSP+8. R14
then goes to RDI for the PLT jump through 0x64ee178 to _Unwind_Resume.
The normal path at +0x24 instead reuses RBX for RSP+0x80 before its calls.
The nested pad calls through 0x64df4c0. Its precise policy remains open.

The callsite at 0x64f32b0 points to metadata 0x645ccc0 and receives a
back-reference at metadata+64. Enabled takes metadata in RDI and interest
in SIL, returning true immediately for 2. The enabled branch checks
metadata+56 for zero. Failure uses the FieldSet diagnostic and Location
0x645cd38 (upgrade.rs 217:9). Success builds the following graph, checked
by following loads and stores from 0x2e8c6f3 to the call at 0x2e8c7a4.

| RSP offset | Observed words, with inferred roles |
|---|---|
| +0x20 | Event passed in RDI, tag 1, +0x30 points to ValueSet, +0x38 holds metadata |
| +0x50 | ValueSet points to +0x68, count 1, FieldSet at metadata+48 |
| +0x68 | Explicit triple of pointers to Field, format arguments and vtable 0x645bb78 |
| +0x80 | Four copied FieldSet words followed by field index 0 |
| +0x10 | Literal 0x62269c, word 47 consistent with tagged length 23 for pending upgrade fulfill |

## Source comparison and limits

The MIT sources under src/node115-base/vendor/tracing-0.1.41 and
src/node115-db/vendor/tracing-0.1.44 are independent implementation
inputs. The verifier pins both Cargo.toml, src/macros.rs and src/lib.rs
sets. Both have the interest shortcut. In 0.1.41 event! uses valueset!,
which advances the field iterator with expect and pairs a field reference
with the optional value. Both predictions hold here. In 0.1.44 event!
uses valueset_all!, supplying optional values without that field reference
or iterator check. That expansion alone does not explain this site.
This distinguishes the tested source shapes. Other releases or fork edits
could share the observed behavior. Neither manifest establishes production
version, feature set or graph. Helper names follow the prior value,
[front end](../RE-002-node115-tracing-log-link/README.md) and
[dispatch](../RE-002-node115-tracing-dispatch-link/README.md) comparisons.
No claim of runtime unwinding, exact cleanup types or original fork source.
A remaining check is to identify the two cleanup bodies against source.

## Replay

Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7, x86-64 Intel syntax,
detail on. Static only, no build, masks, catalogue comparison or execution.
The log retains raw FDE, LSDA header and call table, selected code, resolved
calls, and hashes. In-memory controls redirect the pad from +395 to +398
(skipping the exception save) and change the single Field index to 1.
Both fail their respective structural checks after input authentication.

```sh
p=research/work-items/RE-002-node115-local23-tracing-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
