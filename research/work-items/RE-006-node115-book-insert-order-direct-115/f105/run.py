#!/usr/bin/env python3
"""RE-006/i084: bounded direct fixtures for node #115 Book::insert_order 0x5901dd0.

Loads the recovered, SHA-256-verified #115 ELF and calls 0x5901dd0 directly
with a frozen request-buffer layout.  No target instruction is executed
natively; every observation comes from tools/x86_115.py interpreting ELF bytes.
Writes/checks fixtures.json, records.json and direct.log.
"""
import argparse, hashlib, json, struct, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2] / "hyperliquid-source"
sys.path.insert(0, str(ROOT / "research/work-items/RE-006-node115-whole-match-call"))
import replay as r
from replay import x, require

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
BINARY = HERE.parent / "hl-node"
INSERT = r.INSERT
LIMIT = r.LIMIT
A, B, C = r.USERS["A"], r.USERS["B"], r.USERS["C"]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def request_bytes(side, px, lots, tif, red, cloid, user):
    """Freeze the 0xe0-byte request layout observed at the 0x58fcdce call site."""
    b = bytearray([0xA5]) * 0xE0
    for off, n in ((0, 0x10), (0x20, 0x10), (0x30, 0x18), (0x78, 0x6), (0x88, 0x8), (0xB8, 0x8)):
        b[off:off + n] = bytes(n)
    b[0x00:0x08] = struct.pack("<Q", int(lots != 0))
    b[0x08:0x10] = struct.pack("<Q", lots)
    b[0x38:0x40] = struct.pack("<Q", 8)
    b[0x48:0x50] = struct.pack("<Q", int(tif in (3, 4)))
    b[0x50:0x58] = struct.pack("<Q", 8)
    b[0x58:0x60] = struct.pack("<Q", LIMIT)
    b[0x60:0x68] = struct.pack("<Q", px)
    b[0x68:0x78] = user[:16]
    b[0x90:0x98] = struct.pack("<Q", px)
    b[0x98:0xA0] = struct.pack("<Q", 25000)
    b[0xA0] = red & 255
    b[0xA1] = 1 if cloid is not None else 0
    if cloid is not None:
        b[0xA2:0xB2] = cloid
    b[0xB2] = side & 255
    b[0xB8:0xC0] = bytes(8)
    b[0xC8:0xDC] = user
    b[0xDC] = tif & 255
    return bytes(b)


def op_dict(user, side, px, lots, tif=2, red=0, cloid=None, prio=0):
    return dict(user=user, side=side, px=px, lots=lots, tif=tif, red=red, cloid=cloid, prio=prio)


FIXTURES = [
    ("F01_gtc_bid_empty_rest", [],
     op_dict(A, 0, 50000, 1000, 2)),
    ("F02_gtc_ask_empty_rest", [],
     op_dict(A, 1, 50000, 1000, 2)),
    ("F03_alo_noncross_bid_rest",
     [op_dict(A, 1, 50010, 500, 2)],
     op_dict(B, 0, 50000, 1000, 0)),
    ("F04_alo_cross_bid_reject",
     [op_dict(A, 1, 50000, 500, 2)],
     op_dict(B, 0, 50000, 1000, 0)),
    ("F05_ioc_noncross_bid_reject",
     [op_dict(A, 1, 50000, 500, 2)],
     op_dict(B, 0, 49999, 1000, 1)),
    ("F06_frontend_market_partial",
     [op_dict(A, 1, 50000, 400, 2)],
     op_dict(B, 0, 50000, 1000, 3)),
    ("F07_liquidation_market_full",
     [op_dict(A, 1, 50000, 500, 2)],
     op_dict(B, 0, 50000, 500, 4)),
    ("F08_gtc_partial_fill_rest",
     [op_dict(A, 1, 50000, 400, 2)],
     op_dict(B, 0, 50000, 1000, 2)),
    ("F09_gtc_full_fill_price_improvement",
     [op_dict(A, 1, 49990, 500, 2)],
     op_dict(B, 0, 50000, 500, 2)),
    ("F10_gtc_sweep_two_levels_rest",
     [op_dict(A, 1, 50000, 300, 2), op_dict(C, 1, 50010, 300, 2)],
     op_dict(B, 0, 50010, 1000, 2)),
]


def direct_step(w, op):
    req = request_bytes(op["side"], op["px"], op["lots"], op["tif"],
                        op["red"], op["cloid"], op["user"])
    R = w.zero(0x100)
    EV = w.new(24)
    w.words(EV, 0, 8, 0)
    REQ = w.new(0x110, req)
    w.call(INSERT, (R, w.B, REQ, op["prio"], 0, w.S, EV))
    return R, EV, req


def observe(w, R, EV):
    ok = w.q(R) != LIMIT
    if ok:
        raw = [w.q(R + 8) + 0x278 * i for i in range(w.q(R + 16))]
        w.R_fill = lambda j: raw[j]
        fills = w.fills(R)
        out, tags = w.events(EV, fills, raw)
        reply = "ok %d %d" % (w.q(R + 0x38), w.u(R + 0x51, 1))
    else:
        code = w.q(R + 8)
        require(code >> 63, "error reason")
        extra = (["%016x" % w.q(R + k) for k in (16, 24)] if code == LIMIT + 6
                 else ["%016x" % w.q(R + 16)] if code == LIMIT + 1 else [])
        reply = "error " + " ".join([str(code ^ LIMIT), *extra])
        fills, out, tags = [], [], []
        w.R_fill = lambda j: 0
    return dict(reply=reply, fills=fills, events=out, tags=tags)


def make_world(image, patches=None):
    w = r.World(image, patches)
    w.build([A, B, C])
    return w


def run_fixture(image, fixture, patches=None):
    fid, pre, final = fixture
    w = make_world(image, patches)
    obs = []
    reqs = []
    last = None
    for i, op in enumerate(pre + [final]):
        R, EV, req = direct_step(w, op)
        reqs.append(req)
        o = observe(w, R, EV)
        obs.append("step %d reply %s" % (i, o["reply"]))
        obs.append("step %d fills %s" % (i, json.dumps(o["fills"])))
        obs.append("step %d tags %s" % (i, json.dumps(o["tags"])))
        obs.extend("step %d %s" % (i, line) for line in o["events"])
        last = o
    state = w.state()
    obs.extend("state " + line for line in state)
    return dict(w=w, obs=obs, final=last, state=state, reqs=reqs, steps=w.steps,
                seen=set(getattr(w, "seen", ())) or set(w.cache))


def whole_control(image, fixture):
    """Same sequence through the pinned caller 0x58fc770 (World.place)."""
    fid, pre, final = fixture
    w = make_world(image)
    for op in pre:
        w.place(op["user"], op["side"], op["px"], op["lots"], op["tif"],
                op["red"], op["cloid"], op["prio"])
    op = final
    R, EV = w.place(op["user"], op["side"], op["px"], op["lots"], op["tif"],
                    op["red"], op["cloid"], op["prio"])
    o = observe(w, R, EV)
    return o, w.state()


def inverted(image, at):
    op = image.blob[image.offset(at)]
    if 0x70 <= op <= 0x7F:
        return {at: op ^ 1}
    second = image.blob[image.offset(at) + 1]
    require(op == 0x0F and 0x80 <= second <= 0x8F, "not a conditional jump %#x" % at)
    return {at + 1: second ^ 1}


def call_abi_capture(image):
    """Capture registers/stack at the caller's 0x58fcdce site for the control order."""
    w = make_world(image)
    orig = r.World.step
    captures = []

    def step(self, row):
        if row.va == INSERT:
            captures.append(dict(
                rdi=self.regs[7], rsi=self.regs[6], rdx=self.regs[2],
                rcx=self.regs[1], r8=self.regs[8], r9=self.regs[9],
                rsp=self.regs[4], ret=self.q(self.regs[4]),
                stack_args=[self.q(self.regs[4] + 8 * i) for i in range(1, 17)],
                request=self.memory.bytes_at(self.regs[2], 0xE0)))
        return orig(self, row)

    r.World.step = step
    try:
        w.place(A, 0, 50000, 1000, 2, 0, None, 0)
    finally:
        r.World.step = orig
    require(len(captures) == 1, "one target entry capture")
    c = captures[0]
    req = c["request"]
    require(c["ret"] == 0x58FCDD3, "call-site return address")
    require(c["rcx"] == 0 and c["r8"] == 0 and c["r9"] == w.S, "register ABI")
    require(struct.unpack_from("<Q", req, 0x08)[0] == 1000, "req lots")
    require(struct.unpack_from("<Q", req, 0x60)[0] == 50000, "req price")
    require(req[0xDC] == 2 and req[0xB2] == 0, "req tif/side")
    require(req[0x68:0x78] == A[:16] and req[0xC8:0xDC] == A, "req owner lanes")
    require(struct.unpack_from("<Q", req, 0x98)[0] == 25000, "req fixed build field")
    # Decode the prologue from the function entry for the ABI record.
    rows = []
    va = INSERT
    for _ in range(16):
        ins = x.decode(lambda a, n: image.blob[image.offset(a):image.offset(a) + n], va)
        rows.append(dict(at=hex(va), op=ins.op, width=ins.width,
                         cc=ins.cc, target=(hex(ins.target) if ins.target else None),
                         bytes=image.blob[image.offset(va):image.offset(va) + ins.size].hex()))
        va = ins.next
        if ins.op == "sub" and va > INSERT + 8:
            break
    return dict(
        entry="0x5901dd0",
        returns_into="0x58fcdd3 (caller 0x58fc770 + 0x65e)",
        entry_registers=dict(
            rdi="0x%x (reply/sret slot)" % c["rdi"],
            rsi="0x%x (scratch pointer)" % c["rsi"],
            rdx="0x%x (0xe0-byte request)" % c["rdx"],
            rcx=c["rcx"], r8=c["r8"],
            r9="0x%x (exchange S)" % c["r9"],
            rsp="0x%x" % c["rsp"], return_address=hex(c["ret"]),
            stack_arg7="0x%x (journal Vec)" % c["stack_args"][0]),
        request_layout=dict(
            base_hex=req.hex(), base_sha256=sha256(req),
            offset_0x08="lots (u64)", offset_0x38="fixed 8", offset_0x48="market flag (TIF 3/4)",
            offset_0x50="fixed 8", offset_0x58="signed key marker 0x8000000000000000",
            offset_0x60="limit price (u64)", offset_0x68="owner prefix 16 bytes",
            offset_0x98="fixed 25000 in this exchange build", offset_0xa0="reduce-only byte",
            offset_0xa1="client-id present byte", offset_0xa2="client-id 16 bytes",
            offset_0xb2="side byte (0 bid, 1 ask)", offset_0xc8="owner address 20 bytes",
            offset_0xdc="TIF byte (0 ALO, 1 IOC, 2 GTC, 3 FrontendMarket, 4 LiquidationMarket)",
            priority="two dwords in rcx and r8"),
        prologue=rows)


def mutations(image, fixtures, base):
    executed = {f[0]: base[f[0]]["seen"] for f in fixtures}
    start, end = image.exact_fde(INSERT)
    require((start, end) == (INSERT, 0x5905CE9), "insert FDE")
    all_jumps = sorted(set().union(*executed.values()))
    jumps = []
    for a in all_jumps:
        if not (start <= a < end):
            continue
        op = image.blob[image.offset(a)]
        if 0x70 <= op <= 0x7F or (op == 0x0F and 0x80 <= image.blob[image.offset(a) + 1] <= 0x8F):
            jumps.append(a)
    named_specs = [
        (0x59025CB, "F04_alo_cross_bid_reject", "ALO crossing gate (would_cross byte at +0x70)"),
        (0x59025BB, "F05_ioc_noncross_bid_reject", "immediate-TIF crossing gate (would_cross byte at +0x70)"),
        (0x590265D, "F01_gtc_bid_empty_rest", "price upper-cap compare against 10^15"),
    ]
    named = []
    for at, fid, why in named_specs:
        require(fid in base, "named fixture %s" % fid)
        try:
            m = run_fixture(image, next(f for f in fixtures if f[0] == fid), inverted(image, at))
            outcome = "differs" if m["obs"] != base[fid]["obs"] else "unchanged"
        except Exception as e:
            outcome = "stops " + type(e).__name__
        require(outcome == "differs", "named mutation undetected %#x: %s" % (at, outcome))
        named.append(dict(at=hex(at), fixture=fid, why=why, outcome=outcome))

    rows = {}
    differs = stops = unchanged = runs = 0
    for at in jumps:
        patch = inverted(image, at)
        outcome = None
        for fid, _, _ in fixtures:
            if at not in executed[fid]:
                continue
            runs += 1
            try:
                m = run_fixture(image, next(f for f in fixtures if f[0] == fid), patch)
                if m["obs"] != base[fid]["obs"]:
                    outcome = (fid, "differs")
                    break
            except Exception as e:
                outcome = (fid, "stops " + type(e).__name__)
                break
        if outcome is None:
            unchanged += 1
            rows[hex(at)] = None
        else:
            if outcome[1] == "differs":
                differs += 1
            else:
                stops += 1
            rows[hex(at)] = dict(fixture=outcome[0], outcome=outcome[1])
    return dict(
        named=named,
        swept=dict(
            function=hex(INSERT), fde=[hex(start), hex(end)],
            executed_conditional_jumps=len(jumps), jumps=len(jumps),
            differs=differs, stops=stops, unchanged=unchanged,
            probe_runs=runs, unchanged_addresses=sorted(k for k, v in rows.items() if v is None),
            results=rows),
        recipe="invert each conditional jump executed by any of the 10 fixture sequences, "
               "one at a time; probe only fixtures that executed that address; compare full "
               "sequence observations (reply, fills, journal events/tags, final state) to base.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", action="store_true")
    args = ap.parse_args()
    blob = BINARY.read_bytes()
    require(len(blob) == TARGET_SIZE, "binary size")
    require(sha256(blob) == TARGET_SHA, "binary SHA-256")
    image = x.load_image(str(BINARY))
    start, end = image.exact_fde(INSERT)
    body = blob[image.offset(start):image.offset(start) + end - start]
    t0 = time.time()
    base = {}
    fixture_rows = []
    total_steps = 0
    log = []
    for fid, pre, final in FIXTURES:
        fixture = (fid, pre, final)
        m = run_fixture(image, fixture)
        base[fid] = m
        total_steps += m["steps"]
        # ABI equivalence control against the pinned caller for the final transition.
        # The caller allocates a fresh exchange order-id (S+0x38) after a rejected
        # target return; compare that one field separately from target book-local state.
        whole_o, whole_state = whole_control(image, fixture)
        final_o = m["final"]
        def tail_state(lines):
            require(lines and lines[0].startswith("book "), "state header")
            return ["book <next-id omitted>" + lines[0][lines[0].index(" ", 5):]] + lines[1:]
        delta = int(whole_state[0].split()[1]) - int(m["state"][0].split()[1])
        reject = final_o["reply"].startswith("error")
        eq = dict(
            reply=final_o["reply"] == whole_o["reply"],
            fills=final_o["fills"] == whole_o["fills"],
            target_events_prefix=(whole_o["events"][:len(final_o["events"])] == final_o["events"]),
            tags_prefix=(whole_o["tags"][:len(final_o["tags"])] == final_o["tags"]),
            state_tail=(tail_state(m["state"]) == tail_state(whole_state)),
            caller_next_order_id_delta=delta,
        )
        require(all(eq[k] for k in ("reply", "fills", "target_events_prefix", "tags_prefix", "state_tail")),
                "direct/caller mismatch %s: %r" % (fid, eq))
        require(delta == (1 if reject else 0), "caller rejection delta %s: %d" % (fid, delta))
        fixture_rows.append(dict(
            id=fid,
            pre_ops=[{**op, "user": r.NAMES[op["user"]], "request_hex": req.hex(),
                      "request_sha256": sha256(req)} for op, req in zip(pre, m["reqs"])],
            incoming={**final, "user": r.NAMES[final["user"]], "request_hex": m["reqs"][-1].hex(),
                      "request_sha256": sha256(m["reqs"][-1])},
            reply=final_o["reply"], fills=final_o["fills"], events=final_o["events"],
            tags=final_o["tags"], final_state=m["state"],
            instructions=m["steps"], caller_equivalence=eq))
        log.append("%s steps=%d reply=%s fills=%d events=%d caller_next_id_delta=%d" % (
            fid, m["steps"], final_o["reply"], len(final_o["fills"]), len(final_o["events"]), delta))
        print(log[-1], flush=True)

    abi = call_abi_capture(image)
    muts = mutations(image, FIXTURES, base)
    print("swept", {k: v for k, v in muts["swept"].items() if k not in ("unchanged_addresses", "results")}, flush=True)

    fixtures_doc = dict(
        schema="RE-006-node115-book-insert-order-direct-i084-fixtures/1",
        target_sha256=TARGET_SHA, binary_bytes=TARGET_SIZE,
        note="Frozen direct-call request buffers for 0x5901dd0; all unused/padding bytes are fixed to the observed caller frame pattern.",
        base_request_hex=abi["request_layout"]["base_hex"],
        fixtures=[dict(id=f[0], pre=[{**op, "user": r.NAMES[op["user"]]} for op in f[1]],
                       incoming={**f[2], "user": r.NAMES[f[2]["user"]]}) for f in FIXTURES])
    records = dict(
        schema="RE-006-node115-book-insert-order-direct-i084/1",
        target=dict(sha256=TARGET_SHA, bytes=TARGET_SIZE, fde=[hex(start), hex(end)],
                    fde_bytes=end - start, fde_sha256=sha256(body),
                    entry=hex(INSERT)),
        binary_path=str(BINARY),
        recovered_lfs_object=dict(local_sha256=TARGET_SHA, local_bytes=TARGET_SIZE,
                                  in_tree_pointer_sha256=sha256((ROOT / "artifacts/node/115/hl-node").read_bytes())),
        plan_boundary=dict(
            digest_bound_plan_present=False,
            note="HYPERLIQUID-RESEARCH-PLAN-i004.md and the Mac-local RE-006-node115-book-insert-order-direct-115 evidence directory are absent on this host; fixture IDs F01-F10 are authored here from the pinned target and graph facts and must not be reported as the absent plan's named IDs."),
        abi=abi,
        instructions=total_steps,
        fixtures=fixture_rows,
        equivalence_control=dict(caller="0x58fc770", call_site="0x58fcdce",
                                 all_pass=True,
                                 caller_post_return_next_order_id=dict(
                                     accepted_fixtures=0, rejected_fixtures=1,
                                     note="After a target error return the pinned caller advances exchange next-order-id S+0x38 by one; direct target leaves it unchanged."),
                                 note="For every fixture final transition, reply, fills, remaining book-local state, target-emitted event/tag prefix, and all state except the caller-only next-order-id allocation match the same target entered through the pinned caller. The caller also appends post-return order/end/open/fill response records."),
        mutations=muts,
        boundaries=dict(
            run=[
                "Direct call of 0x5901dd0 only, with calls into real dependency functions stubbed by the offline interpreter scaffolding from RE-006-node115-whole-match-call/replay.py.",
                "All 10 fixed fixture sequences F01-F10 executed once in base sweep and under single-jump mutation controls.",
                "Direct-vs-caller equivalence control executed at each fixture final transition.",
                "GitHub LFS object read-only recovery and SHA-256 verification only."],
            not_run=[
                "Native execution of artifacts/node/115/hl-node (forbidden; ELF bytes only interpreted offline).",
                "The exhausted original 10 fixture IDs from the absent digest-bound i004 plan; no claim is made that those IDs were run.",
                "Other insert call sites/copies: 0x58f3542, 0x58f4ff2, 0x58f57d2, perp engine copy 0x23ebea0, third-layout copy 0x5909b30.",
                "Whole-caller matching-engine semantics beyond the equivalence control, cancellation path 0x58e0280, RE-003 and RE-008 component claims.",
                "Risk/pre-trade paths not reached by these direct fixtures (e.g. min-notional, margin, funding, cap/other reason paths), network writes, PR/issue/comment/approval/merge/deploy/money actions."],
            authorization=dict(
                github_access="read-only LFS download; no writes, PRs, issues, comments, reviews, approvals, merges or deployments.",
                local_writes="only files under i084/evidence/book-insert-order-direct and the recovered binary copy under i084/evidence/.",
                scope="RE-006 node #115 insert-order FDE only; kept distinct from RE-003 and RE-008.")),
    )
    records_text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    fixtures_text = json.dumps(fixtures_doc, indent=1, sort_keys=True) + "\n"
    log_text = "\n".join(log) + "\nmutations_named=%d\n" % len(muts["named"]) + \
               "mutations_swept=%s\n" % json.dumps({k: v for k, v in muts["swept"].items() if k not in ("unchanged_addresses", "results")}, sort_keys=True) + \
               "total_instructions=%d elapsed=%.2fs\n" % (total_steps, time.time() - t0)
    if args.save:
        (HERE / "fixtures.json").write_text(fixtures_text, encoding="utf-8")
        (HERE / "records.json").write_text(records_text, encoding="utf-8")
        (HERE / "direct.log").write_text(log_text, encoding="utf-8")
        print("saved", sha256(records_text.encode()), "elapsed %.1fs" % (time.time() - t0))
    else:
        old_f = (HERE / "fixtures.json").read_text(encoding="utf-8")
        old_r = (HERE / "records.json").read_text(encoding="utf-8")
        if old_f != fixtures_text or old_r != records_text:
            import difflib
            for label, old, new in (("fixtures", old_f, fixtures_text), ("records", old_r, records_text)):
                if old != new:
                    print("\n".join(list(difflib.unified_diff(old.splitlines(), new.splitlines(), label, "new"))[:40]))
            raise AssertionError("drift")
        print("ok", sha256(records_text.encode()))


if __name__ == "__main__":
    main()
