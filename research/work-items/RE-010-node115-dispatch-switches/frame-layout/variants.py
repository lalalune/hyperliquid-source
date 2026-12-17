#!/usr/bin/env python3
"""Apply cumulative source transforms to dispatch.rs and compare both inner routers."""
import difflib
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(PARENT))
import verify  # parent packet: digest check, ET_REL parser, flags, switch table

SOURCE = ROOT / "src/action-dispatch/src/dispatch.rs"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
H = chr(35)

HELPERS = {
    "cuser": '''
{H}[inline]
fn cuser_reply<P, V, C: Inner<P, V>>(c: &mut C, user: Key, v: &P) -> C::Reply {{
    C::fold(if c.mode() == 3 {{
        Err(C::mode_error())
    }} else {{
        c.cuser_modify(user, v);
        Ok(())
    }})
}}
''',
    "owned": '''
{H}[inline]
fn sign_withdrawal_reply<P, V, C: Inner<P, V>>(c: &mut C, user: Key, v: &P) -> C::Reply {{
    C::fold(c.validator_sign_withdrawal(user, v))
}}
{H}[inline]
fn finalized_withdrawal_reply<P, V, C: Inner<P, V>>(c: &mut C, user: Key, v: &P) -> C::Reply {{
    C::fold(c.vote_eth_finalized_withdrawal(user, v))
}}
{H}[inline]
fn bole_reply<P, V, C: Inner<P, V>>(c: &mut C, user: Key, v: &P) -> C::Reply {{
    C::fold(c.bole(user, v))
}}
''',
}

STEPS = [
    ("baseline", [], None),
    ("cuser_by_value", [(
        '''                let user = *u;
                C::fold(if c.mode() == 3 {
                    Err(C::mode_error())
                } else {
                    c.cuser_modify(user, v);
                    Ok(())
                })''',
        "                cuser_reply(c, *u, v)")], "cuser"),
    ("owned_key_folds", [
        ("Action::ValidatorSignWithdrawal(v) => C::fold(c.validator_sign_withdrawal(*u, v)),",
         "Action::ValidatorSignWithdrawal(v) => sign_withdrawal_reply(c, *u, v),"),
        ('''            Action::VoteEthFinalizedWithdrawal(v) => {
                C::fold(c.vote_eth_finalized_withdrawal(*u, v))
            }''', "            Action::VoteEthFinalizedWithdrawal(v) => finalized_withdrawal_reply(c, *u, v),"),
        ("Action::Bole(v) => C::fold(c.bole(*u, v)),", "Action::Bole(v) => bole_reply(c, *u, v),"),
    ], "owned"),
    ("withdraw_match", [(
        "                    C::fold(c.cwithdraw(u, v[4]))",
        '''                    match c.cwithdraw(u, v[4]) {
                        Ok(()) => C::fold(Ok(())),
                        Err(e) => C::fold(Err(e)),
                    }''')], None),
]


def shape(ins):
    """Exact text except relocated or position-dependent operands."""
    if (ins.mnemonic == "call" or ins.mnemonic.startswith("j")) and "[" not in ins.op_str:
        return ins.mnemonic + " N"
    if "rip" in ins.op_str or ins.mnemonic == "call" or ins.mnemonic.startswith("j"):
        return ins.mnemonic + " " + re.sub(r"0x[0-9a-f]+", "N", re.sub(r"\[rip[^\]]*\]", "[rip]", ins.op_str))
    return ins.mnemonic + " " + ins.op_str


def compare(target, body, base):
    t = list(CS.disasm(target, base))
    s = list(CS.disasm(body, 0))
    require(sum(i.size for i in t) == len(target) and sum(i.size for i in s) == len(body), "decode gap")
    a, b = [shape(i) for i in t], [shape(i) for i in s]
    m = difflib.SequenceMatcher(None, a, b, autojunk=False)
    hunks = []
    for tag, i1, i2, j1, j2 in m.get_opcodes():
        if tag != "equal":
            hunks.append(dict(kind=tag, target=["%x %s %s" % (i.address, i.mnemonic, i.op_str) for i in t[i1:i2]],
                              source=["%x %s %s" % (i.address, i.mnemonic, i.op_str) for i in s[j1:j2]]))
    same = sum(n for _, _, n in m.get_matching_blocks())
    frame = [i.op_str for i in s[:8] if i.mnemonic == "sub" and i.op_str.startswith("rsp")]
    return dict(target_bytes=len(target), source_bytes=len(body), target_instructions=len(t),
                source_instructions=len(s), shape_equal_instructions=same,
                source_frame=frame, hunks=hunks)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(text, temp):
    (temp / "dispatch.rs").write_text(text)
    roots = (PARENT / "roots.rs").read_text()
    old = '#[path = "../../../src/action-dispatch/src/dispatch.rs"]'.replace("#", H)
    require(roots.count(old) == 1, "roots path")
    (temp / "roots.rs").write_text(roots.replace(old, H + '[path = "dispatch.rs"]'))
    (temp / "cases.rs").write_text((PARENT / "cases.rs").read_text())
    lib, obj = temp / "libslots.rlib", temp / "roots.o"
    subprocess.run(["rustc", "--crate-type=rlib", *verify.FLAGS, PARENT / "slots.rs", "-o", lib], check=True)
    args = ["rustc", "--extern", "slots=" + str(lib), *verify.FLAGS, temp / "roots.rs"]
    subprocess.run([*args, "--crate-type=bin", "--emit=obj", "-o", obj], check=True)
    tests = temp / "cases"
    subprocess.run([*args, "--test", "-o", tests], check=True)
    out = subprocess.run([tests, "--test-threads=1", "-q"], check=True, capture_output=True, text=True).stdout
    return verify.Object(obj.read_bytes()), out.strip().splitlines()[-1].split(";")[0]


def main():
    node = verify.read_target(verify.NODE.read_bytes())
    text = SOURCE.read_text()
    rows = []
    central = None
    for name, edits, helper in STEPS:
        for old, new in edits:
            require(text.count(old) == 1, name + ": transform anchor")
            text = text.replace(old, new)
        if helper:
            text += HELPERS[helper].format(H=H)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
            obj, tests = build(text, Path(temp))
            row = dict(step=name, source_sha256=sha256(text.encode()).hexdigest(), rust_tests=tests)
            for switch in ("direct", "timed", "central"):
                body = obj.data[".text." + [s for s in obj.functions
                                              if s[0].startswith("_ZN5roots8dispatch%d%s17h" % (len(switch), switch))][0][0]]
                start, _, size = verify.SWITCHES[switch]
                target = node.blob[node.offset(start):node.offset(start) + size]
                if switch == "central":
                    central = central or body
                    require(body == central, name + ": central body changed")
                    row["central_bytes"] = len(body)
                    continue
                row[switch] = compare(target, body, start)
            rows.append(row)
        d, t = row["direct"], row["timed"]
        print("%-16s direct %d/%d shape-equal %d/%d hunks %d frame %s | timed %d/%d shape-equal %d/%d hunks %d | %s" % (
            name, d["source_bytes"], d["target_bytes"], d["shape_equal_instructions"], d["target_instructions"],
            len(d["hunks"]), d["source_frame"], t["source_bytes"], t["target_bytes"],
            t["shape_equal_instructions"], t["target_instructions"], len(t["hunks"]), row["rust_tests"]))
    (HERE / "variants.json").write_text(json.dumps(dict(target_sha256=verify.SHA, flags=verify.FLAGS,
                                                        rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
                                                        steps=rows), indent=1) + "\n")


if __name__ == "__main__":
    main()
