# SPDX-License-Identifier: MIT
"""Schedules for the pinned compiler output. No object or ELF bytes enter here."""

import re

from layout_backend import require

STEPS = ("builder", "tag", "vacant", "finish", "missing", "join")


def once(text, old, new):
    require(text.count(old) == 1, "unexpected compiler input " + old[:60])
    return text.replace(old, new)


def selector(module):
    body, = re.findall(r"^define [^\n]*8selector17h[^\n]*\{\n.*?^}\n", module, re.M | re.S)
    return body


def check_sources(early, imported):
    # Check the 48-byte Builder in the maintenance rlib before SROA.
    # Its 24-byte name starts at +16. The Option word at +8 is undef.
    launch, = re.findall(r"^define void @launch\(.*?^}\n", early, re.M | re.S)
    for item in (
        "%5 = alloca [48 x i8], align 8",
        "store i64 -9223372036854775808, ptr %4, align 8",
        "%7 = getelementptr inbounds i8, ptr %5, i64 16",
        "@llvm.memcpy.p0.p0.i64(ptr align 8 %7, ptr align 8 %4, i64 24, i1 false)",
        "%8 = load i64, ptr @0, align 8",
        "store i64 %8, ptr %5, align 8",
        "%11 = getelementptr inbounds i8, ptr %5, i64 40",
        "store i8 0, ptr %11, align 8",
        "7builder7Builder15spawn_unchecked17h",
    ):
        require(launch.count(item) == 1, "pre-optimization builder " + item)
    require("@0 = private unnamed_addr constant <{ [8 x i8], [8 x i8] }> "
            "<{ [8 x i8] zeroinitializer, [8 x i8] undef }>" in early, "stack size")
    # Before the final ThinLTO passes the split tests the tree tag first.
    parts = selector(imported).split("9split_off17h")
    require(len(parts) == 3, "two history splits")
    for part in parts[1:]:
        require(re.search(r"icmp eq i64 %\d+, -9223372036854775808\n  br i1 ",
                          part.split("Drop$GT$4drop17h")[0][:920]), "tree test")


def builder(body):
    # Keep the whole builder live through the call and pass its name by
    # address. The remaining scalar arguments have already been folded.
    body = once(body, "%15 = alloca [24 x i8], align 8", "%15 = alloca [48 x i8], align 8")
    store = "  store i64 -9223372036854775808, ptr %15, align 8"
    line, = [row for row in body.splitlines() if row.startswith(store)]
    init = "\n".join((
        "  %builder.name = getelementptr inbounds nuw i8, ptr %15, i64 16",
        line.replace("ptr %15", "ptr %builder.name"),
        "  store i64 0, ptr %15, align 8",
        "  %builder.flag = getelementptr inbounds nuw i8, ptr %15, i64 40",
        "  store i8 0, ptr %builder.flag, align 8",
    ))
    body = once(body, line, init)
    use = "dereferenceable(24) %15, i64 noundef 0, i64 undef, i1 noundef zeroext false"
    return once(body, use, use.replace("%15", "%builder.name"))


def tag(body, name, word, tree, ring, done):
    # Expand the very same two switch cases, retaining the default edge.
    old = f"""  switch i64 %{word}, label %{ring} [
    i64 -9223372036854775808, label %{tree}
    i64 0, label %{done}
  ]"""
    new = f"""  %{name}.tree = icmp eq i64 %{word}, -9223372036854775808
  br i1 %{name}.tree, label %{tree}, label %{name}.ring

{name}.ring:
  %{name}.empty = icmp eq i64 %{word}, 0
  br i1 %{name}.empty, label %{done}, label %{ring}"""
    return once(body, old, new)


def positions(lines, op, index):
    token = f"@llvm.lifetime.{op}.p0(ptr nonnull %{index})"
    return [i for i, line in enumerate(lines) if token in line]


def scopes(body, out, parent, omit):
    # The tree insertion writes an OccupiedEntry. The ring insertion
    # supplies its two scalars directly to the PHIs. There is no access
    # to the tree result on the ring path.
    lines = body.splitlines(keepends=True)
    tree, ring = positions(lines, "start", out)
    stop, = positions(lines, "end", out)
    done, = positions(lines, "end", parent)
    release, _ = positions(lines, "end", out - 2)
    require(tree < ring < release < stop < done, "entry scopes")
    result = f"sret([32 x i8]) align 8 captures(none) dereferenceable(32) %{out},"
    require(result in "".join(lines[tree:ring]), "tree result")
    gap = "".join(lines[ring + 1:release + 1])
    require("10insert_mut17h" in gap and not re.search(rf"%{out}\b", gap), "ring path")
    require(lines[stop + 1].strip() == "br label %" + lines[done - 1].split(":")[0],
            "insertion exit")
    if omit != "vacant":
        lines[release] += lines[ring]
        lines[ring] = ""
    if omit != "finish":
        lines[done] = lines[stop] + lines[done]
        lines[stop] = ""
    return "".join(lines)


def missing(body, iterator, test, empty, exit_block):
    # Route the last miss through the earlier misses' common end marker.
    # The success path still releases the iterator before the key copy.
    lines = body.splitlines(keepends=True)
    last, common = positions(lines, "end", iterator)
    require(lines[last] == lines[common] and lines[common - 1].startswith(f"{empty}:")
            and lines[common + 1].strip() == f"br label %{exit_block}", "iterator scope")
    key, = positions(lines, "start", iterator - 1)
    require(lines[key - 1].startswith(f"{empty + 1}:") and last < common < key, "split key")
    lines[key] = lines[last] + lines[key]
    lines[last] = ""
    old = f"br i1 %{test}, label %{exit_block}, label %{empty + 1}"
    return once("".join(lines), old, old.replace(f"%{exit_block}", f"%{empty}"))


def join(body, first, second):
    # The two normal exits perform identical copies. The exceptional
    # replacement remains separate and is verified by the path checker.
    def block(index):
        head, tail = body.split(f"\n{index}:")
        text = tail.split("\n\n", 1)[0].split("\n", 1)[1]
        return head, tail, text

    head, tail, left = block(first)
    right = block(second)[2]
    require(left == right and len(left.splitlines()) == 3 and "llvm.memcpy." in left
            and "i64 32, i1 false" in left and "lifetime.end" in left, "shared transfer")
    return head + f"\n{first}:" + tail.replace(left, f"  br label %{second}", 1)


def schedule(module, omit=None):
    """Apply the same six choices to both histories. Only the last five concern maps."""
    original = selector(module)
    text = original if omit == "builder" else builder(original)
    for name, result, parent, iterator, test, empty, exit_block, word, tree, ring, done in (
        ("raw", 32, 36, 35, 716, 717, 732, 721, 722, 725, 729),
        ("linked", 22, 40, 39, 1398, 1399, 1414, 1403, 1404, 1407, 1411),
    ):
        if omit != "tag":
            text = tag(text, name, word, tree, ring, done)
        text = scopes(text, result, parent, omit)
        if omit != "missing":
            text = missing(text, iterator, test, empty, exit_block)
        if omit != "join":
            text = join(text, tree + 2, done)
    return once(module, original, text)
