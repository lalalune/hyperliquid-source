# RE-011 · p02: form_urlencoded Serializer<UrlQuery>::append_pair (two copies)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change.
Published-crate code (form_urlencoded 1.2.1 through url 2.5.4) instantiated for `url::UrlQuery`: registered with
component `evm-rpc` and `dependency: vendored-crates`, not first-party credit.

## Result

Observation: the two 299-byte FDEs 0x17094b0..0x17095db and 0x27400b0..0x27401db each equal
`<form_urlencoded::Serializer<url::UrlQuery>>::append_pair` compiled from [harness/src/main.rs](harness/src/main.rs)
with [harness/build.sh](harness/build.sh) outside its relocation fields (267 and 263 raw-equal bytes, 530 of 598).
Two new windows in [dep-vendored-crates-06.json](../../byte-windows/dep-vendored-crates-06.json); neither extent
was registered before. Commands and outputs: [offline.log](offline.log).

Context (observation, [census.py](census.py) `context_check`): both bodies store the `&` separator and `=` and call
`form_urlencoded::append_encoded` 0x1770ca0 twice (the free fn `append_pair` is inlined; 0x1770ca0 has no other
callers in #115). 0x17094b0 is called once, from 0x17491f6 in the evm-rpc write-forwarder poll body 0x17480e0
(the owner of the url-query drop window 0x174ed40, packet RE-011-i3922-evm-rpc-url-query-drop). 0x27400b0 is called
from 0x2ae8a30 and 0x2cb4240, which lie in unregistered functions next to the exact copies 0x2abc040 and 0x2c9fc60 of
that drop; the evm-rpc component is inferred from that pairing, not proven for those two callers.

Build settings (observation, offline.log): the size matches only with `codegen-units = 1` and no `extend_pairs`
user. At 4 and 16 units the method is 108 bytes and calls an out-of-line 239-byte free `append_pair`.
Relocation fields are compared as linker fields; their values are not used.
