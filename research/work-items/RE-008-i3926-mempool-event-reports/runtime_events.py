"""Observe the existing multistep test without changing any decision or assertion."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VOTE = ROOT / "src/node115-consensus"
TRACE = HERE.parent / "RE-008-node115-consensus-multistep-trace/trace.tsv"
TEST = VOTE / "tests/multistep_trace.rs"
TIME = "2026-12-16T00:12:57"


def digest(data):
    return sha256(data).hexdigest()


def fixture():
    source = TEST.read_bytes()
    # These reports were captured on traces A..I, the header and first 321 steps
    # of the file. Trace J (91 later steps) is outside this packet's observations.
    trace = b"".join(TRACE.read_bytes().splitlines(keepends=True)[:322])
    if digest(source) != "1675f556badf2e340dad37703b31e5341acd39a6e2bc7018154df77988902282":
        raise ValueError("integration test drift")
    if digest(trace) != "b6e290278c6f049e2b47ceba4d8f6977168055c9572d78510cdee146fdf3bb8c":
        raise ValueError("trace drift")
    text = source.decode()
    # The second test replays RE-008-i3926-pair23-A-mempool. Drop it here.
    first, last = "#[test]\nfn restricted_admission_and_commit_reclassification()", "fn check_trace("
    full = "check_trace(TRACE, 412);"
    if [text.count(s) for s in (first, last, full)] != [1, 1, 1]:
        raise ValueError("step count")
    text = text[:text.index(first)] + text[text.index(last):]
    text = text.replace(full, "check_trace(TRACE, 321);")
    for old, before, after in (
        ("let report = vote.register_block(header);", "let input_hash = header.block_hash;",
         "report_registration(id, input_hash, &report);"),
        ("let report = vote.add_tx(", "let fixture_address = decoded.as_ref().map(|tx| tx.broadcaster);", ""),
        ('assert_eq!(report.outcome.tx_hash(), key, "{id}: hash");', "",
         "report_local(id, &report.outcome, fixture_address);"),
    ):
        if text.count(old) != 1:
            raise ValueError("trace observer site")
        text = text.replace(old, "\n".join((before, old, after)))
    path = "../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv"
    if text.count(path) != 1:
        raise ValueError("trace include")
    return text.replace(path, "trace.tsv") + "\n" + (HERE / "observe.rs").read_text(), trace


def observe(out):
    deps = out / "app"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", VOTE / "Cargo.toml", "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    folder = out / "trace"
    folder.mkdir()
    main, data = fixture()
    (folder / "trace.tsv").write_bytes(data)
    (folder / "program.rs").write_text(main)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--error-format=short", "--test",
                    "program.rs", "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "node115_consensus="+str(deps / "debug/libnode115_consensus.rlib"),
                    "-o", "trace-test"], cwd=folder, check=True)
    subprocess.run([folder / "trace-test", "--test-threads=1"], cwd=folder, check=True)
    observations = (folder / "observed.tsv").read_bytes()
    print("321 steps", len(observations.splitlines()), "reports", len(observations), digest(observations))
    return observations


def fixture_key(label):
    """Same synthetic label pattern as h(label) in the recorded trace harness."""
    raw = label.encode("ascii")
    return bytes(((i*29) & 255) ^ raw[i % len(raw)] for i in range(32)).hex()


def checked_hex(text, size):
    if len(text) != size*2 or bytes.fromhex(text).hex() != text:
        raise ValueError("expected full lower-case field")
    return "0x" + text


def expected(observed):
    """Compute the carried fields and order independently from trace effects."""
    import csv
    source = fixture()[1].decode("ascii")
    events = []
    for row in csv.DictReader(source.splitlines(), delimiter="\t"):
        for action in row["effects"].split(";"):
            for marker, kind in (("liner:store_block_unknown_tx_hashes", "unknown"),
                                 ("liner:evicting_displaced_block", "eviction"),
                                 ("liner:register_block", "register"),
                                 ("liner:add_tx_ok", "local")):
                if marker == action:
                    events.append((row, kind))
    if len(events) != 60:
        raise ValueError("trace event count")
    lines = []
    for (expected_row, expected_kind), line in zip(events, observed.decode("ascii").splitlines(), strict=True):
        name, kind, key, *args = line.split("\t")
        if (name, kind) != (expected_row["id"], expected_kind):
            raise ValueError("trace order")
        fields = expected_row["input"]
        first = checked_hex(key, 32)
        if kind == "local":
            addr, = args
            if addr != fields.split("/")[3].encode().hex()*20:
                raise ValueError("fixture address")
            body = ["add_tx", first, checked_hex(addr, 20), "ok"]
        elif kind == "unknown":
            txs = fields.split(":tx=")[1].split(",")
            known = {pair.split("/")[0] for group in expected_row["batches"].split("|")
                     if group.startswith(("first:", "second:"))
                     for pair in group.split(":")[1].split(",")}
            missing = [fixture_key(v) for v in txs if v not in known]
            if missing != [key, *args]:
                raise ValueError("missing transaction order")
            body = ["store_block unknown tx hashes", ["0x"+v for v in missing]]
        else:
            names = [item.split(":")[1] for item in expected_row["effects"].split(";")
                     if item.startswith("hash_string:")]
            output = expected_row["al"]
            if kind == "eviction":
                if output != "ok:1" or args or key != fixture_key(names[0]):
                    raise ValueError("eviction")
                # Synthetic display text for the supplied string slot.
                body = ["evicting displaced block", first, first]
            else:
                if key != fixture_key(fields.split(":")[0]):
                    raise ValueError("registered key")
                if output in ("ok:0", "ok:1"):
                    old = "-" if output == "ok:0" else fixture_key(names[0])
                    if args != ["registered", old]:
                        raise ValueError("replacement")
                    value = {"Registered": None if old == "-" else "0x"+old}
                elif output == "not_new" and args == ["not_new"]:
                    value = {"NotNew": {"BlockAlreadyRegistered": first}}
                elif output.startswith("stale:") and args == output.split(":"):
                    value = {"NotNew": {"BadBlockRound": {
                        "block_round": int(args[1]), "last_commit_round": int(args[2])}}}
                elif output == "conflict" and args == ["conflict", fixture_key(names[0])]:
                    value = {"Equivocation": {"Equivocation": {
                        "known_block": "0x"+args[1], "new_block": first}}}
                else:
                    raise ValueError("registration result")
                body = ["register_block", first, value]
        lines.append(json.dumps([TIME, body], separators=(",", ":"), sort_keys=True) + "\n")
    if digest(observed) != "96f622c1f2bbb95cd2aca6342e9ba589da2b8168127ed6217efbe6c4d922058a":
        raise ValueError("recorded projection changed")
    return "".join(lines).encode("ascii")
