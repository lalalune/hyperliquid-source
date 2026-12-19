# RE-002 · drop_in_place::<Result<(), io::Error>> copies under the thread_local dtor guard

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

## What the evidence shows

Four 10-byte functions at 0x16f4800, 0x26b57c0, 0x2e94e60 and 0x3f42d30 had no window. The owner table listed them as sysroot:std leads (rule callers-dependency). Each is test rdi,rdi; jne rel32; ret. Each jne lands on the start of a registered core drop_in_place::<std::io::Error> window, and each function has exactly one direct call, from inside a registered copy of std::sys::thread_local::abort_on_dtor_unwind::DtorUnwindGuard::drop (0x262d960 and its FDE twins 0x16eef40, 0x2e93fe0, 0x3ee70f0). That guard prints the fatal runtime error through Write::write_fmt and drops the returned io::Result<()> before aborting.

The code is the core drop glue for Result<(), io::Error> after LLVM argument promotion: the internal drop function receives the niche-encoded value (0 means Ok) instead of a pointer. [lib.rs](lib.rs) reproduces the same situation in a small crate: a Drop impl that writes to stderr and aborts, plus other users of io::Error so its drop stays out of line. [build.sh](build.sh) compiles it with rustc 1.95.0, opt-level 3, overflow checks, PIC, one codegen unit, as an ET_REL object. The function has its own section and is exactly 10 bytes.

[drops.py](drops.py) verify (output in [offline.log](offline.log)):

* all 4 bodies are equal outside the 4-byte jne displacement (6 of 6 non-relocation bytes; raw-equal 6/10), and a one-bit change of any non-relocation byte is rejected;
* the relocation in the compiled object is R_X86_64_PLT32 against drop_in_place::<std::io::Error>; in the node each displacement resolves to a registered drop_in_place::<std::io::Error> window;
* each copy has a single caller, inside a registered DtorUnwindGuard::drop window.

Negative control in the log: taking the address of drop_in_place::<Result<(), io::Error>> keeps the pointer argument and gives an 11-byte cmp QWORD PTR [rdi],0 body, which does not fit.

## Registration

Four new windows, 40 bytes, relocation-qualified, in research/byte-windows/dep-rust-core-dtor-guard-result-drop.json. Component foundation, dependency rust-core: this is upstream core drop glue for a std type, like the four already registered copies of the same body (0x161a620, 0x5ccc930, 0x5cdfa40, 0x5d00950), which are not credited here. The displacement values are not taken from a linked image; they are checked against the registered callees in the target.

## Not shown

The owner table rule callers-dependency gives these functions to sysroot:std; the code is core drop glue. No claim is made about the guard copies themselves (registered elsewhere) or about the TLS destructor callers.

## Replay

    bash research/work-items/RE-002-node115-dtor-guard-result-drop/build.sh work/dtor-guard-result-drop
    python3 research/work-items/RE-002-node115-dtor-guard-result-drop/drops.py build work/dtor-guard-result-drop/dg.o
    python3 research/work-items/RE-002-node115-dtor-guard-result-drop/drops.py verify
