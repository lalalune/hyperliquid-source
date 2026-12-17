#!/usr/bin/env python3
"""Probe CWithdraw arm source forms on the owned_key_folds step of ../variants.py."""
import json
import os
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LAYOUT = HERE.parent
PARENT = LAYOUT.parent
ROOT = HERE.parents[4]
sys.path.insert(0, str(PARENT))
sys.path.insert(0, str(LAYOUT))
import verify
import variants

H = chr(35)


def b(text):
    return text.replace("LBR", chr(123)).replace("RBR", chr(125))


THEN = "                    C::fold(c.cwithdraw(u, v[4]))"
ARM = b("""                if v[4] < 0x0ccc_cccc_cccc_cccc LBR
                    C::fold(c.cwithdraw(u, v[4]))
                RBR else LBR
                    C::fold(Err(C::amount_error(v[4])))
                RBR""")
FOLD = "Ok(()) => C::fold(Ok(())), Err(e) => C::fold(Err(e))"
I = "                    "
A = "                "
DROP = "impl Drop for Error LBR fn drop(&mut self) LBR black_box(0); RBR RBR\n"
NOGVN = ["-Zmir-enable-passes=-GVN", "-Zunstable-options", "-Csymbol-mangling-version=legacy"]
SLOT_OTHER = "Other([u128; 6]),"

FORMS = [
    ("fold_call", "then", THEN, "", None),
    ("match", "then", I + "match c.cwithdraw(u, v[4]) LBR " + FOLD + " RBR", "", None),
    ("let_match", "then", I + "let r = c.cwithdraw(u, v[4]); match r LBR " + FOLD + " RBR", "", None),
    ("err_first", "then", I + "match c.cwithdraw(u, v[4]) LBR Err(e) => C::fold(Err(e)), Ok(()) => C::fold(Ok(())) RBR", "", None),
    ("if_let", "then", I + "if let Err(e) = c.cwithdraw(u, v[4]) LBR C::fold(Err(e)) RBR else LBR C::fold(Ok(())) RBR", "", None),
    ("is_ok", "then", I + "let r = c.cwithdraw(u, v[4]); if r.is_ok() LBR C::fold(Ok(())) RBR else LBR C::fold(r) RBR", "", None),
    ("at_binding", "then", I + "match c.cwithdraw(u, v[4]) LBR Ok(()) => C::fold(Ok(())), r @ Err(_) => C::fold(r) RBR", "", None),
    ("ref_scrutinee", "then", I + "let r = c.cwithdraw(u, v[4]); match &r LBR Ok(()) => C::fold(Ok(())), Err(_) => C::fold(r) RBR", "", None),
    ("map_or_else", "then", I + "c.cwithdraw(u, v[4]).map_or_else(|e| C::fold(Err(e)), |()| C::fold(Ok(())))", "", None),
    ("err_option", "then", I + "match c.cwithdraw(u, v[4]).err() LBR None => C::fold(Ok(())), Some(e) => C::fold(Err(e)) RBR", "", None),
    ("zst_ok", "then", I + "match c.cwithdraw(u, v[4]).map(|()| Zst) LBR Ok(Zst) => C::fold(Ok(())), Err(e) => C::fold(Err(e)) RBR",
     "struct Zst;\n", None),
    ("reassign", "then", I + "let mut r = c.cwithdraw(u, v[4]); if r.is_ok() LBR r = Ok(()); RBR match r LBR " + FOLD + " RBR", "", None),
    ("arg_helper", "then", I + "finish_withdraw::<P, V, C>(c.cwithdraw(u, v[4]))",
     H + "[inline]\nfn finish_withdraw<P, V, C: Inner<P, V>>(r: Result<(), C::Error>) -> C::Reply LBR match r LBR " + FOLD + " RBR RBR\n", None),
    ("call_helper", "then", I + "withdraw_reply(c, u, v[4])",
     H + "[inline]\nfn withdraw_reply<P, V, C: Inner<P, V>>(c: &mut C, u: &Key, amount: u64) -> C::Reply LBR match c.cwithdraw(u, amount) LBR " + FOLD + " RBR RBR\n", None),
    ("if_value", "arm", A + "let r = if v[4] < 0x0ccc_cccc_cccc_cccc LBR c.cwithdraw(u, v[4]) RBR else LBR Err(C::amount_error(v[4])) RBR;\n" + A + "match r LBR " + FOLD + " RBR", "", None),
    ("fold_if", "arm", A + "C::fold(if v[4] < 0x0ccc_cccc_cccc_cccc LBR c.cwithdraw(u, v[4]) RBR else LBR Err(C::amount_error(v[4])) RBR)", "", None),
    ("match_error_drop", "then", I + "match c.cwithdraw(u, v[4]) LBR " + FOLD + " RBR", "", "drop"),
    ("match_error_cell", "then", I + "match c.cwithdraw(u, v[4]) LBR " + FOLD + " RBR", "", "cell"),
    ("match_no_mir_gvn", "then", I + "match c.cwithdraw(u, v[4]) LBR " + FOLD + " RBR", "", "nogvn"),
]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def base_text():
    text = variants.SOURCE.read_text()
    for name, edits, helper in variants.STEPS:
        if name == "withdraw_match":
            break
        for old, new in edits:
            require(text.count(old) == 1, name + ": transform anchor")
            text = text.replace(old, new)
        if helper:
            text += variants.HELPERS[helper].format(H=H)
    require(text.count(ARM) == 1 and text.count(THEN) == 1, "cwithdraw arm anchor")
    return text


def slots_text(kind):
    text = (PARENT / "slots.rs").read_text()
    if kind in (None, "nogvn"):
        return text
    require(text.count(SLOT_OTHER) == 1 and text.count("pub enum Error") == 1, "slots Error anchor")
    if kind == "cell":
        return text.replace(SLOT_OTHER, "Other([std::cell::Cell<u128>; 6]),")
    return text + b(DROP)


def build(text, slots, temp, extra):
    (temp / "dispatch.rs").write_text(text)
    (temp / "slots.rs").write_text(slots)
    roots = (PARENT / "roots.rs").read_text()
    old = H + "[path = \"../../../src/action-dispatch/src/dispatch.rs\"]"
    require(roots.count(old) == 1, "roots path")
    (temp / "roots.rs").write_text(roots.replace(old, H + "[path = \"dispatch.rs\"]"))
    (temp / "cases.rs").write_text((PARENT / "cases.rs").read_text())
    lib, obj, ir = temp / "libslots.rlib", temp / "roots.o", temp / "roots.ll"
    subprocess.run(["rustc", "--crate-type=rlib", *verify.FLAGS, temp / "slots.rs", "-o", lib], check=True)
    env = dict(os.environ, RUSTC_BOOTSTRAP="1") if extra else None
    subprocess.run(["rustc", "--extern", "slots=" + str(lib), *verify.FLAGS, *extra, temp / "roots.rs", "--crate-type=bin",
                    "--emit=obj=" + str(obj) + ",llvm-ir=" + str(ir)], check=True, env=env)
    return verify.Object(obj.read_bytes()), ir.read_text()


def markers(ir, switch):
    head = "8dispatch%d%s17h" % (len(switch), switch)
    start = [m.start() for m in re.finditer(r"\ndefine [^\n]*" + head, ir)]
    require(len(start) == 1, switch + ": IR define")
    body = ir[start[0]:ir.index("\n}\n", start[0])]
    slots = sorted(set(re.findall(r"9cwithdraw17h[0-9a-f]+E\"\(ptr [^%]*(%[\w.]+)", body)))
    require(len(slots) >= 1, switch + ": cwithdraw call in IR")
    return [dict(slot=s, lifetime_start=("lifetime.start.p0(ptr nonnull " + s + ")") in body,
                 lifetime_end=("lifetime.end.p0(ptr nonnull " + s + ")") in body) for s in slots]


def main():
    node = verify.read_target(verify.NODE.read_bytes())
    base = base_text()
    rows = []
    for name, where, form, helper, slot_kind in FORMS:
        text = base.replace(THEN if where == "then" else ARM, b(form)) + b(helper)
        slots = slots_text(slot_kind)
        with tempfile.TemporaryDirectory() as temp:
            obj, ir = build(text, slots, Path(temp), NOGVN if slot_kind == "nogvn" else [])
        row = dict(form=name, source_sha256=sha256(text.encode()).hexdigest(),
                   slots_sha256=sha256(slots.encode()).hexdigest(),
                   extra_rustc_flags=NOGVN if slot_kind == "nogvn" else [])
        for switch in ("direct", "timed"):
            body = obj.data[".text." + [s for s in obj.functions
                                          if s[0].startswith("_ZN5roots8dispatch%d%s17h" % (len(switch), switch))][0][0]]
            start, _, size = verify.SWITCHES[switch]
            target = node.blob[node.offset(start):node.offset(start) + size]
            row[switch] = variants.compare(target, body, start)
            row[switch]["cwithdraw_result"] = markers(ir, switch)
        rows.append(row)
        d, t = row["direct"], row["timed"]
        print("%-17s direct %d/%d shape-equal %d/%d hunks %2d frame %s markers %s | timed %d/%d hunks %2d frame %s" % (
            name, d["source_bytes"], d["target_bytes"], d["shape_equal_instructions"], d["target_instructions"],
            len(d["hunks"]), d["source_frame"], "/".join("%s:%d%d" % (m["slot"], m["lifetime_start"], m["lifetime_end"])
                                                          for m in d["cwithdraw_result"]),
            t["source_bytes"], t["target_bytes"], len(t["hunks"]), t["source_frame"]), flush=True)
    (HERE / "forms.json").write_text(json.dumps(dict(target_sha256=verify.SHA, flags=verify.FLAGS,
                                                     rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                                                     forms=rows), indent=1) + "\n")


if __name__ == "__main__":
    main()
