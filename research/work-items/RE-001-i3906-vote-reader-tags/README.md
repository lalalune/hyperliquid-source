# RE-001 · The error tag changes across vote reader boundaries

Foundation / rust-alloc, #3906. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The [vote visitor](../RE-001-map-vote-state-37aabf0/README.md)
distinguishes 135 and 134 after calling 0x3f536d0. The cleanup of
an intermediate row inside that reader tests 134. The
[unique key readers](../RE-001-node115-foundation-json-unique-key-state/README.md)
use 135 for the boxed error case. These tests describe local storage.
Applying the outer visitor's interpretation to every slot would
select the wrong destructor.

| Caller | Cleanup | Tag | Other live path |
|---|---|---:|---|
| 0x405be20 | 0x3f351d0 | 135 | 0x3f30760 |
| 0x3f76870 | 0x3f366a0 | 135 | 0x3f30760 |
| 0x3f536d0 | 0x3f35760 | 134 | 0x3f3ee20 then 0x3f29320 |

The second reader calls the first at 0x3f76a1f. Both 124-byte
destructors protect the nested I/O call at +69 with pad +97.
The 174-byte row destructor also protects the action at [53,61).
Its pad at +142 advances by 240 and releases the value, as does the
normal path. Each caller has independent direct calls to the same
payload and I/O targets. Replay checks eight cleanup sites and eleven
direct calls. The [error model](../RE-001-i3906-reader-error-slots/README.md)
supplies the nested box. External hooks represent opaque payloads.
No action implementation or callee coverage is claimed.

Three complete FDEs contribute 342/422 raw and 334/334 outside
22 checked compiler fields. Replay flips each byte to require a
changed edge or failed comparison. No captured code executes.

From the root with Rust 1.95.0 for x86_64-unknown-linux-gnu, Capstone
5.0.7 and the pinned FDE index, run

    python3 research/work-items/RE-001-i3906-vote-reader-tags/verify.py
    python3 -m unittest discover -s tests -p test_vote_reader_tags_115.py
