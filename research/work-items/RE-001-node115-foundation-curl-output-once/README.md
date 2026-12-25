RE-001 #115: curl output handoff, one attempt (0x1535f10)
========================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 191 bytes (0x1535f10..0x1535fcf). The compiled function has the FDE's length and every byte outside
the 8 relocation fields is equal (159 bytes; 161 raw-equal bytes).** Builds with 2, 16 and 1 codegen units give the
same body (offline.log). The source is a new method next to `Prepared::output_with` in
src/node115-base/src/curl.rs:

    pub fn output_once<R>(self, read: impl FnOnce(WaitSpec) -> R) -> R {
        read(WaitSpec { text: self.text, mode: 2 })
    }

called as `prepared.output_once(read)` with the reader of 0x1536720.

Observations
------------

- The function is the entry after 0x1535e50 (RE-001-node115-foundation-curl-output, `output_with` with retries), and
  its slot 0x64e0ed8 follows that function's slot 0x64e0ed0. It moves the 24-byte text into a 32-byte `WaitSpec`
  with mode byte 2 and calls the reader through slot 0x64e0960 (0x1536720, Base command output for startup line
  count), writing the reader's result straight into the return slot. It then drops the `Option<Cleanup>` at +0x18:
  for `Some` it calls 0x1502b80 (base::fu remove_file_if_exists, slot 0x64e0a28), drops an `Err` through its
  vtable, and frees the path. The unwind path calls 0x15393c0, the same cleanup drop as the sibling.
- The owner table lists 0x1535f10 as `component:foundation` (inventory).
- Callees (offline.log): `Option<Cleanup<Temp>>` drop and `panic_in_cleanup` have the body of the compiled function.
  `read` and `remove_file_if_exists` are stand-ins in harness/bound (black-box bodies), so their bodies differ; they
  are registered elsewhere and not claimed here.

Harness notes
-------------

- A cargo workspace replaces the rustc chain of RE-001-node115-foundation-curl-output: `node115_base` (the three
  shared modules by `path), `bound` (stand-ins), `backend` (the caller) and `driver` (tikv-jemallocator 0.6.0).
- A stand-in `remove_file_if_exists` that ignores its path lets ThinLTO drop the pointer and length arguments, and the
  call then differs; the stand-in therefore reads its argument.

Unknowns
--------

- Real method name. Which #115 caller uses it is not traced here.

Reproduce
---------

    research/work-items/RE-001-node115-foundation-curl-output-once/build.sh BUILD/oo2 2
    research/work-items/RE-001-node115-foundation-curl-output-once/build.sh BUILD/oo16 16
    research/work-items/RE-001-node115-foundation-curl-output-once/build.sh BUILD/oo1 1
    python3 research/work-items/RE-001-node115-foundation-curl-output-once/replay.py BUILD/oo2 BUILD/oo16 BUILD/oo1
    python3 research/work-items/RE-001-node115-foundation-curl-output-once/replay.py
    python3 research/work-items/RE-001-node115-foundation-curl-output-once/register.py

tests/test_foundation_curl_output_once_115.py rechecks the retained body against #115 without a build.
