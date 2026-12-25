"""Why the six generic tag-two destructors cannot fire on these producer paths."""
from bindings import direct, result, verify_ops
from flow import Flow, detail, require

# Call, decoder, result stack offset, JE to drop, load at the destination.
SITES = {
    0x2698000: (0x337, 0x26985D0, 0x4F8, 0x364, 0x40D),
    0x2698F40: (0x84, 0x26985D0, 0x3C8, 0xC9, 0x16C),
    0x3D4A640: (0x273, 0x3D48180, 0xD0, 0x29C, 0x160),
    0x3D4ACF0: (0x262, 0x3D48330, 0xC0, 0x28B, 0x178),
    0x3D4B410: (0x265, 0x3D484F0, 0xA0, 0x48B, 0x173),
    0x3D4C440: (None, 0x3D48180, None, 0xBA, 0xCB),
}


def producers(binary):
    facts = {}
    for decoder, good, bad, write, tag in (
        (0x3D48180, 0x132, 0x155, 0x15A, 0x14D),
        (0x3D48330, 0x146, 0x169, 0x16E, 0x161),
        (0x3D484F0, 0x5B, 0x13D, 0x142, None),
    ):
        f = Flow(binary, decoder)
        require([pc for pc, _ in f.definitions(decoder + write, "rax")[0]] ==
                [decoder + good, decoder + bad], "complete decoder tag definitions")
        require(f.definitions(decoder + write, "rbx")[0] == [(0, "rdi")], "decoder result pointer")
        sites = {write: "mov qword ptr [rbx], rax"}
        if tag:
            sites.update({good: "xor eax, eax", tag: "mov qword ptr [rbx + 8], 4", bad: "mov eax, 1"})
            require(f.pred[decoder + bad] == {decoder + tag}, "error payload tag before outer error")
        else:
            sites.update({good: "mov eax, 5", bad: "mov eax, 4"})
        facts[hex(decoder)] = dict(output=verify_ops(f, sites), success=0 if tag else 5, error=4)
    f = Flow(binary, 0x26985D0)
    require(f.pred[f.start + 0x14A] == {f.start + 0x122, f.start + 0x143}, "archive returns")
    require(f.pred[f.start + 0x143] == {f.start + 0x13B}, "archive error payload")
    require(f.pred[f.start + 0x10F] == {f.start + 0x52}, "guarded success copy")
    require(f.definitions(f.start + 0x52, "rflags")[0] == [(f.start + 0x4D, "rflags")], "success condition")
    checks = verify_ops(f, {0x14: "mov rbx, rdi", 0x4D: "cmp dword ptr [rsp + 0x78], 2",
        0x52: "jne 0x26986df", 0x10F: "lea rsi, [rsp + 0x78]", 0x114: "mov edx, 0x3e0",
        0x119: "mov rdi, rbx", 0x13B: "mov qword ptr [rbx + 8], 4", 0x143: "mov qword ptr [rbx], 2"})
    facts[hex(f.start)] = dict(output=checks, success_copy=direct(f, 0x11C, "memcpy"),
                               success="first dword differs from 2", outer_error=2, error=4)
    return facts


def slot_path(binary):
    # The sole observed caller of the slot batch delete passes through the
    # 96-byte rows built in the prefix scan, without changing the result fields.
    scan = Flow(binary, 0x3D4A1F0)
    stores = verify_ops(scan, {0x23B: "lea rdi, [rsp + 0xd0]", 0x277: "lea rcx, [rsp + 0x78]",
        0x294: "movups xmm0, xmmword ptr [rsp + 0xd0]", 0x2A8: "movups xmmword ptr [rcx], xmm0",
        0xF7: "mov rax, qword ptr [rsp + 0x10]", 0xFC: "lea rcx, [r14 + r14*2]", 0x100: "shl rcx, 5", 0x12D: "movups xmm3, xmmword ptr [rsp + 0x70]",
        0x132: "movups xmmword ptr [rax + rcx + 0x30], xmm3",
        0x111: "movups xmm0, xmmword ptr [rsp + 0x80]",
        0x119: "movups xmmword ptr [rax + rcx + 0x40], xmm0",
        0x2D5: "movups xmm0, xmmword ptr [rsp + 8]", 0x2DA: "movaps xmmword ptr [rsp + 0x20], xmm0",
        0x33F: "movaps xmm0, xmmword ptr [rsp + 0x20]", 0x344: "movups xmmword ptr [rbx + 0x20], xmm0"})
    p = 0x3C27D10
    ins = {i.address - p: i for i in binary.decode(p)}
    for offset, target in ((0x23, scan.start), (0x1D9, 0x3D4C440)):
        require(ins[offset].mnemonic == "call" and binary.dest(ins[offset]) == target, "slot producer chain")
    for offset, op in ((0x1E, "rdi, [rsp + 0x50]"), (0x35, "xmm0, xmmword ptr [rsp + 0x70]"),
                       (0x3B, "xmmword ptr [rsp + 0x10], xmm0"), (0x7D, "rcx, qword ptr [rsp + 0x18]"),
                       (0x8F, "qword ptr [rsp + 8], rcx"), (0x1B8, "rcx, qword ptr [rsp + 8]"),
                       (0x1C2, "qword ptr [rsp + 0x58], rcx"), (0x1D1, "rsi, [rsp + 0x50]")):
        require(ins[offset].op_str == op, "slot vector handoff")
    return dict(decode=direct(scan, 0x246, 0x3D48180), stores=stores, stride=96,
                handoff=[detail(ins[off]) for off in (0x1E, 0x23, 0x35, 0x3B, 0x7D, 0x8F,
                                                      0x1B8, 0x1C2, 0x1D1, 0x1D9)])


def excluded(flow, i):
    a = flow.start
    call, decoder, base, je, load = SITES[a]
    require(flow.pred[a + load] == {a + je}, "one entry into destructor block")
    require(i.op_str == "qword ptr [rax]" and flow.definitions(i.address, "rax")[0] == [(a + load, "rax")],
            "error release method")
    compare = {0x2698000: 0x352, 0x2698F40: 0xBF, 0x3D4A640: 0x28A,
               0x3D4ACF0: 0x279, 0x3D4B410: 0x488, 0x3D4C440: 0xB4}[a]
    require(flow.definitions(a + je, "rflags")[0] == [(a + compare, "rflags")], "guard flags")
    guard = {je: f"je {a + load:#x}"}
    evidence = dict(producer=hex(decoder), required_error=2, produced_error=4)
    if call is None:
        guard.update({0x11: "mov r14, rsi", 0x20: "movups xmm0, xmmword ptr [r14]",
                      0x2E: "movaps xmmword ptr [rsp + 0x40], xmm0", 0x38: "mov rax, qword ptr [rsp + 0x48]",
                      0x60: "lea rax, [r15 + 0x60]", 0x6D: "mov r15, rax", 0x70: "mov rcx, qword ptr [rax + 0x38]", 0x7E: "mov rax, qword ptr [r15 + 0x40]",
                      0xAF: "test rcx, rcx", 0xB2: "je 0x3d4c520", 0xB4: "cmp rax, 2"})
        evidence["proof"] = "slot_path"
    else:
        evidence["call"] = direct(flow, call, decoder)
        address = flow.definitions(a + call, "rdi")[0]
        require(len(address) == 1, "one result slot")
        lea = flow.ins[address[0][0]]
        require(lea.mnemonic == "lea" and lea.op_str.endswith(f"[rsp + {base:#x}]"), "result slot")
        evidence["result_slot"] = detail(lea)
        if a == 0x2698000:
            guard.update({0x33C: "mov r13, qword ptr [rsp + 0x4f8]", 0x344: "cmp r13, 2", 0x348: "jne 0x269838c",
                          0x34A: "mov rax, qword ptr [rsp + 0x500]", 0x352: "cmp rax, 2"})
        elif a == 0x2698F40:
            guard.update({0x89: "mov rbp, qword ptr [rsp + 0x3c8]", 0x91: "mov r13, qword ptr [rsp + 0x3d0]",
                          0xA9: "cmp rbp, 2", 0xAD: "jne 0x269903d", 0xBF: "cmp r13, 2"})
        elif a == 0x3D4B410:
            guard.update({0x26A: "mov rax, qword ptr [rsp + 0xa0]", 0x272: "cmp rax, 5",
                          0x276: "jne 0x3d4b887", 0x488: "cmp eax, 2"})
            require(flow.definitions(a + 0x488, "rax")[0] == [(a + 0x26A, "rax")], "contract tag")
        else:
            guard.update({call + 5: f"cmp dword ptr [rsp + {base:#x}], 1",
                          call + 13: ("jne 0x3d4a904" if a == 0x3D4A640 else "jne 0x3d4afa3"),
                          call + 15: f"mov rax, qword ptr [rsp + {base + 8:#x}]", call + 23: "cmp rax, 2"})
    evidence["guard"] = verify_ops(flow, guard)
    evidence["load"] = detail(flow.ins[a + load])
    return result("unreachable", "excluded_error_tag", evidence)
