# SPDX-License-Identifier: MIT
"""Control flow and instruction scheduling for the checked clock/cache model."""
import re

from stage import need, one


def barrier(*values):
    """Empty template. Only the inputs and scheduling point constrain LLVM."""
    regs = ",".join("r" for _ in values)
    return f'  call void asm sideeffect "", "{regs}"({", ".join(values)}) nounwind\n'


def body_of(module):
    body, = re.findall(r"^define [^\n]*7Context5reply17[^\n]*\{\n.*?^}\n", module, re.M | re.S)
    return body


def schedule(module, omit=None):
    # Require the two origins and field accesses from this Rust graph.
    body = body_of(module)
    t = body
    for n, delta in ((86, 40), (88, 184), (92, 96)):
        need(t.count(f"  %{n} = getelementptr inbounds nuw i8, ptr %_135.i, i64 {delta}\n") == 1,
             "certificate pointer")
    need("  %_82.i = icmp ult i64 %end, %start1\n" in t, "reversed span")
    if omit != "span":
        mark = "  br i1 %_82.i,"
        t = one(t, mark, barrier() + mark)
    if omit != "addresses":
        mark = "  %89 = load i64, ptr %88,"
        t = one(t, mark, barrier("ptr %86", "ptr %88") + mark)

    # Both addresses already exist. Select the pointer directly and keep
    # the field lookup on the chosen certificate path.
    t = one(t, """  %..i = select i1 %.not29.i, i64 40, i64 184
  %90 = getelementptr inbounds nuw i8, ptr %_135.i, i64 %..i""",
            "  %90 = select i1 %.not29.i, ptr %86, ptr %88")
    lines = body.splitlines()
    load, = [s for s in lines if s.startswith("  %lower.sroa.0.0.i = load i64,")]
    need("  %91 = getelementptr inbounds nuw i8, ptr %90, i64 48\n" in t, "selected round")
    for label, pointer in (("timeout", "%91"), ("cert", "%92")):
        mark, = [s for s in lines if s.startswith("  " + pointer + " = getelementptr")]
        read = load.replace("%lower.sroa.0.0.in.i", pointer)
        read = read.replace("%lower.sroa.0.0.i", "%" + label + ".round")
        jump = "\n  br label %bb25.i"
        t = one(t, mark + jump, mark + "\n" + read + jump)
    merged = "  %lower.sroa.0.0.in.i = phi ptr [ %91, %bb23.i ], [ %92, %bb24.i ]"
    t = one(t, merged + "\n" + load,
            "  %lower.sroa.0.0.i = phi i64 [ %timeout.round, %bb23.i ], [ %cert.round, %bb24.i ]")

    # Separate the low error edge, then order the independent result
    # fields. The four PHIs keep their original values and predecessors.
    phis = [row for row in lines if " = phi i64 " in row and "%bb31.i" in row]
    need(len(phis) == 4 and all("%bb25.i" in row and "%bb27.i" in row for row in phis),
         "expected four result fields")
    new = list(phis)
    if omit != "edge":
        edge = "  br i1 %_62.not.i, label %bb27.i, label %bb33.i"
        t = one(t, edge, "  br i1 %_62.not.i, label %bb27.i, label %low\nlow:\n"
                + barrier() + "  br label %bb33.i")
        new = [row.replace("%bb25.i", "%low") for row in new]
    if omit != "order":
        new[0], new[-1] = new[-1], new[0]
    t = one(t, "\n".join(phis), "\n".join(new))
    return one(module, body, t)
