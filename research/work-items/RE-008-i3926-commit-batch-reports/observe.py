"""Project commit reports from the existing consensus multistep test."""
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
    for site, suffix, report in (
        ("let report = vote.commit_and_vote(", 'assert_eq!(row["al"], exit_of(&report.vote),', "&report"),
        ("let report = vote.add_tx(", "assert_eq!(report.outcome.tx_hash(),", "&report.commit"),
    ):
        if text.count(site) != 1 or text.count(suffix) != 1:
            raise ValueError("commit observer site")
        text = text.replace(site, "let prior = vote.clone();\n                " + site)
        capture = f"project_commit(id, &prior, {report}, &labels);"
        text = text.replace(suffix, capture + "\n                " + suffix)
    path = "../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv"
    if text.count(path) != 1:
        raise ValueError("trace include")
    return text.replace(path, "trace.tsv") + "\n" + (HERE / "observe.rs").read_text(encoding="utf-8"), trace


def observe(out):
    deps = out / "app"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", VOTE / "Cargo.toml", "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    folder = out / "trace"
    folder.mkdir()
    main, data = fixture()
    (folder / "trace.tsv").write_bytes(data)
    (folder / "program.rs").write_text(main, encoding="utf-8")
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


LOCAL = HERE.parent / "RE-008-i3926-mempool-event-reports/observed.tsv"
CAPTURE = "b0ff3bc1d3e248523ee5a09d2e77e0ae9b0706c35b62280cbe703444ec6db662"


def labels(row, name):
    field = row["pending"] if name == "pending" else row["batches"]
    for group in field.split("|"):
        key, _, values = group.partition(":")
        if key == name or name == "pending":
            return [v.split("/")[0] for v in values.split(",") if v not in ("", "-")]
    return []


def timestamp(arrival):
    date, seconds, nanos = arrival
    if date != 0xFD55EA or not 0 <= seconds < 86400 or not 0 <= nanos < 10**9:
        raise ValueError("trace timestamp")
    stamp = f"2026-12-16T{seconds//3600:02}:{seconds//60%60:02}:{seconds%60:02}"
    if nanos:
        digits = 3 if nanos % 1_000_000 == 0 else 6 if nanos % 1000 == 0 else 9
        stamp += "." + f"{nanos:09}"[:digits]
    return stamp


def expected(observed):
    """Reconstruct the projection from the saved trace, independently of the Rust report."""
    import csv
    trace = list(csv.DictReader(fixture()[1].decode("ascii").splitlines(), delimiter="\t"))
    # I uses transaction identifiers from the earlier, separately pinned admission replay.
    local = LOCAL.read_bytes()
    if digest(local) != "96f622c1f2bbb95cd2aca6342e9ba589da2b8168127ed6217efbe6c4d922058a":
        raise ValueError("admission observations")
    admissions = {step: key for step, kind, key, *_ in
                  (r.split("\t") for r in local.decode("ascii").splitlines()) if kind == "local"}
    lines, records = [], []
    for i, row in enumerate(trace):
        step = row["id"]
        if i == 0 or step[0] != trace[i-1]["id"][0]:
            batches, bodies, identifiers = {}, {}, {}
        name, data = row["step"], row["input"]
        effects = row["effects"].split(";")
        if name in ("batch", "txbatch"):
            for item in data.split(":", 1)[1].split(","):
                parts = item.split("/")
                batches[parts[0]] = (int(parts[1]), int(parts[2]),
                                     tuple(int(x, 0) for x in parts[5].split(":")) if len(parts) > 5 else None)
        if name == "addtx" and step in admissions:
            key, size, *_ = data.split("/")
            inserted, = [x.split(":") for x in effects if x.startswith("inserted:")]
            if inserted[1] != key:
                raise ValueError("insertion label")
            identifiers[key] = admissions[step]
            batches[key] = (int(size), int(inserted[-1]), tuple(int(x, 0) for x in inserted[2:5]))
        if name in ("block", "register") and (name == "block" or row["al"].startswith("ok:")):
            body = data.split(":", 1)[0]
            bodies[body] = data.split(":tx=")[1].split(",") if ":tx=" in data else []
        if "liner:committed" not in effects:
            continue

        def cell(label):
            return label + "=" + identifiers.get(label, fixture_key(label))

        def raw(label):
            return "0x" + cell(label).split("=")[1]

        def save(kind, fields, body):
            lines.append("\t".join([step, kind, *fields]) + "\n")
            records.append(json.dumps([TIME, body], separators=(",", ":")) + "\n")

        gauges = {int(slot): int(value) for marker, slot, value in
                  (s.split(":") for s in effects if s.startswith("gauge:"))}
        previous = trace[i-1]
        # Delivery appends the committed blocks oldest first. The writer
        # consumes the order in which the parent walk collected them.
        ids = [t[2:] for t in row["outbound"].split(",") if t.startswith("0=")]
        blocks = ids[-gauges[0]:][::-1]
        txs = [tx for block in blocks for tx in bodies.get(block, [])]
        if (len(blocks), len(txs), sum(batches[tx][0] for tx in txs)) != (gauges[0], gauges[1], gauges[2]):
            raise ValueError("commit gauges")
        save("commit", [",".join(map(cell, blocks)), ",".join(map(cell, txs)) or "-"],
             ["committed", "block hashes", list(map(raw, blocks)), "tx hashes", list(map(raw, txs))])
        sizes, grouped = [], []
        for key in blocks:
            transactions = bodies.get(key, [])
            size, weight = [sum(batches[tx][j] for tx in transactions) for j in (0, 1)]
            sizes.append(f"{cell(key)}:{size}:{weight}")
            grouped.append([raw(key), {"n_bytes": size, "weight": weight}])
        save("sizes", sizes, ["committed block sizes", grouped])
        expired = [k for k in labels(previous, "first") if k not in txs and k not in labels(row, "first")]
        pruned = [k for k in labels(previous, "pending") if k not in labels(row, "pending")]
        if (bool(expired) != ("liner:dropping_txs" in effects) or
                len(expired) != gauges.get(3, 0) or bool(pruned) != ("liner:dropping_blocks" in effects)):
            raise ValueError("drop marker")
        if expired:
            cells = [cell(k) + ":" + ":".join(map(str, batches[k][2])) for k in expired]
            save("expired", cells, ["dropping txs", [[timestamp(batches[k][2]), raw(k)] for k in expired]])
        if pruned:
            save("prune", list(map(cell, pruned)), ["dropping blocks", list(map(raw, pruned))])
    for want, got in zip(lines, observed.decode("ascii").splitlines(keepends=True), strict=True):
        if want != got:
            raise ValueError(f"projection differs at {want.split()[0]} {want.split()[1]}")
    if len(lines) != 29 or digest(observed) != CAPTURE:
        raise ValueError("event set")
    return "".join(records).encode("ascii")
