# RE-001 #3929 — follow spawn through the glibc 2.24 decision

Foundation rust-std and rust-core dependencies. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 29d00c48d5b4c74891dcf9896b898d632decb9ce.
MIT analysis, compiler sections Rust Project MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: root, GNU binutils 2.42, Python 3.12, rustc 1.95.0 and
cached locked dependencies as in [spawn-parent](../spawn-parent/).

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/spawn-glibc-version
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/../spawn-parent/build.sh"
python3 "$q/check.py" >work/glib.log && cmp work/glib.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes compiler and linked
hex, readelf FDEs, relocations, duplicate candidates and static controls.
The parent replay must agree with its published log. This rechecks the
two sv1 builds and uses the same input hashes, registry revision and
ELF coordinates. No captured executable or harness ran.

Proof of change: the matching spawn body at 0x5c85e59 calls glibc_version.
Its caller tests the tag at RBP-0x330. Zero selects 0x5c85e8c.
Otherwise unsigned major below two selects that path, as does major
two with minor below 24. The cmove selects the minor comparison on
major equality. The final je goes to 0x5c86179 for 2.24 or higher.
A static model tests absent, 1.99, 2.23, 2.24 and 3.0 against the
observed instruction sequence. No actual system version is assumed.

The parser calls the same CharSearcher::next_match twice. Resolve
both PLT32 fields by its registered symbol and FDE. For the searcher's
slice failure Location, match compiler file bytes and descriptor tails
through R_X86_64_RELATIVE. The next compiler descriptor has a unique
placement, selecting its 24-byte predecessor among 18 duplicates.
Reject all 17 alternatives, +1 shifts, opcode corruption and truncation.
Keep the three previously placed GOT fields per function from the
hash-checked external-slots compiled baseline. Apply S-4-P to the three
remaining fields. No masks or new imported-function identity claim.

## Controller handoff

Replace these existing windows with the ID-tagged linked hex and
preceding hashes from the log. Seven additional bytes agree.

| Registry ID | ELF VA half-open | Raw | Prior | Linked |
|---|---|---:|---:|---:|
| node115-thinlto-5ca19c0 | 5ca19c0..5ca1d28 | 859 | 868 | 872/872 |
| node115-w2-thinlto-5ca9530 | 5ca9530..5ca9815 | 729 | 738 | 741/741 |

No gate or first-party claim. Next trace Process::wait to pidfd waitid
and resolve the latter's remaining fields.
