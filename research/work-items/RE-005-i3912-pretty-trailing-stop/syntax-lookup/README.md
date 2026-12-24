# RE-005 #3912 · trailingStop diagnostic lookup and allocation failure

Action-wire, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 1cc6dff0c50bf2c5fe2541282d700130b9cee3de. The paired builds
from 60ec7a248f7f44130c846f712942d8bd621179e3 are reused. The driver,
profile, harness lock and vendor serde inputs are unchanged. Does the
lookup reached from the writer's syntax failure distinguish missing
and empty results, and where does allocation failure go?

## Reproduce

From root, follow ../syntax-caller/README.md through both locked builds
and its writer-to-selector replay. Linux x86-64 rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. No ELF execution,
lookup, signing or runtime fixtures.

```bash
set -eo pipefail
q=research/work-items/RE-005-i3912-pretty-trailing-stop/syntax-lookup
PYTHONPATH=work/esc-libs python3 -B "$q/compare.py" work/dec3912C work/dec3912D | diff -u "$q/offline.log" -
```

## Evidence

ELF VAs and decimal offsets. The call at 0x5c9af90 passes the key in
rdx to [0x5c81950,0x5c81a7f). offline.log contains full code, relative
instruction offsets, object fields and bindings. Observed branches give
the following result layout, with names inferred from the linked Rust.

* After acquiring a read lock at 0x64ffff0, +61 calls getenv. Null
  branches to +126 and stores only 2^63 in the first word. No other
  output words are assumed initialized. For a non-null pointer, strlen
  at +78 returning zero branches to +141 and stores (0,1,0).
  Otherwise the ordinary path allocates and copies exactly n bytes,
  then writes (n,pointer,n). These cases feed ../syntax-style.
* On allocation failure +229 supplies edi=1 and rsi=n. The indirect
  call at +237 reaches [0x141e264,0x141e279). Its nonzero branch skips
  capacity overflow at 0x141e280 and calls 0x141e251 via 0x64df490.
  This rejoins the allocation handler from ../syntax-failures. The
  conditional edge does not establish a second failure at runtime.
* The LSDA maps [229,243) to cleanup +245 and [282,295) to +297
  with action 1. Both normal and exceptional releases decrement the
  lock with xadd. When the decremented word masked with 0xbfffffff
  equals 0x80000000, neg overflows and the branch calls 0x5c847a0.
  Cleanup resumes via _Unwind_Resume at +277. The +297 path calls
  0x1680cab, the previously checked panic-in-cleanup destination.

## Implementation and comparison

The ordinary lookup had extent 306 versus 303. The paired writer
previously checked its prologue only. Both fresh linked Rust builds now
agree on the full lookup and dispatcher, respectively 249/303 and 13/21
raw, 303/303 and 21/21 after placement. A preliminary replay using
older cached links gave 250/303 raw. Differences from the fresh links
were confined to the first two bytes of each of the 18 displacement
fields. Use the fresh pair for the figures above.

The lookup has eight PC32 lock references (addend +4 at +54 for the
byte at lock+8, otherwise -4), nine GOTPCREL and one PLT32. The
dispatcher adds two GOTPCREL. All call addends are -4. Replay checks
linked symbol values, #115 relative targets and FDE membership, dynamic
imports and the PLT stub. It uses no other code masks. The lookup
compares the 32-byte LSDA and unwind records excluding personality
displacement, CIE distance, initial PC and LSDA displacement. Dispatcher
unwind excludes CIE distance and initial PC. Thirty bit flips in code,
metadata, call operands and the PLT stub are rejected.

## Results and limitations

Associate the caller edges with existing node115-thinlto-5c81950 and
node115-std-141e264. No new registration or gate. Symbol names on
stripped internal destinations are inferred. Personality identity,
transitive lock helpers, dynamic library implementations and original
link layout remain open. The 0x46d4190 writer still differs in extent.
Next compare its pct capacity load across the indentation loop.
