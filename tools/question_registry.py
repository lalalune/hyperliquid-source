#!/usr/bin/env python3
"""Validate and render the bounded #115 checkpoint/replay question pilot."""
import argparse
from collections import deque
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REPO = "lalalune/hyperliquid-source"
SNAPSHOT_MAX_AGE_SECONDS = 1800
QUESTION_ID = re.compile(r"^qcp-[a-z0-9]+(?:-[a-z0-9]+)*$")
PR_REF = re.compile(r"^https://github\.com/lalalune/hyperliquid-source/pull/(\d+)$")
ISSUE_REF = re.compile(r"^https://github\.com/lalalune/hyperliquid-source/issues/(\d+)$")
GITHUB_WORK_REF = re.compile(
    r"^https://github\.com/lalalune/hyperliquid-source/(?:issues|pull)/(\d+)(?:#[A-Za-z0-9_-]+)?$"
)
HEX_ADDR = re.compile(r"^0x[0-9a-f]+$")
READINESS = {"ready", "in-progress", "blocked", "recorded"}
EVIDENCE_STATES = {"not-started", "unreviewed", "partial", "reviewed"}
REQUIRED = {
    "question_id", "title", "target", "component", "work_type", "scope",
    "readiness", "evidence_status", "prior_attempts", "remaining_gap", "dependencies",
    "downstream_consumer", "acceptance_requirements", "required_capabilities",
    "evidence_review", "linked_issue", "pilot_issue",
}
OPTIONAL = {"binary_ranges", "contradictions"}
GRANT_FIELDS = {
    "question_id", "definition_revision", "owner", "reservation_revision",
    "granted_at", "expires_at", "handoff_url", "supersedes", "prior_work",
}


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def _unique_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name):
    raise ValueError(f"non-JSON number {name}")


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number {text}")
    return value


def _loads(raw, what):
    """Parse one JSON document strictly: no duplicate keys, no NaN or
    Infinity spellings, no overflowing floats, no invalid UTF-8. Every
    registry file and every gh response goes through this one reader, so
    a value the writer would refuse can never be read back in."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(f"{what}: invalid UTF-8: {error}") from error
    try:
        return json.loads(raw, object_pairs_hook=_unique_object_pairs,
                          parse_constant=_reject_constant,
                          parse_float=_finite_float)
    except ValueError as error:
        raise ValueError(f"{what}: {error}") from error


def read_json(path, root=ROOT):
    try:
        display = path.relative_to(root)
    except ValueError:
        display = path
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ValueError(f"Cannot read {display}: {error}") from error
    return _loads(raw, f"Cannot read {display}")


REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED", "COMMENTED", "DISMISSED",
                 "PENDING"}
SNAPSHOT_REVIEW_STATES = {"merged", "changes-requested", "review-requested",
                          "approved-on-current-head",
                          "no-approval-on-current-head"}


def _login(value, what):
    if not isinstance(value, dict) or not isinstance(value.get("login"), str) \
            or not value["login"]:
        raise ValueError(f"{what} has no GitHub login")
    return value["login"]


def _gh_issue(raw, number):
    """Validate one gh issue response; return the snapshot entry for it."""
    what = f"GitHub issue {number} response"
    issue = _loads(raw, what)
    if not isinstance(issue, dict):
        raise ValueError(f"{what} is not an object")
    if issue.get("state") not in ("open", "closed"):
        raise ValueError(f"{what} has no open/closed state")
    if not isinstance(issue.get("assignees"), list):
        raise ValueError(f"{what} assignees is not a list")
    if issue.get("html_url") != f"https://github.com/{REPO}/issues/{number}":
        raise ValueError(f"{what} html_url does not name issue {number}")
    return {"state": issue["state"],
            "assignees": [_login(a, f"{what} assignee")
                          for a in issue["assignees"]],
            "url": issue["html_url"]}


def _gh_pull(raw, number):
    """Validate one gh pull response; return the fields the snapshot uses."""
    what = f"GitHub pull request {number} response"
    pull = _loads(raw, what)
    if not isinstance(pull, dict):
        raise ValueError(f"{what} is not an object")
    if pull.get("state") not in ("open", "closed"):
        raise ValueError(f"{what} has no open/closed state")
    merged_at = pull.get("merged_at")
    if merged_at is not None:
        parse_utc(merged_at, f"{what} merged_at")
    head = pull.get("head")
    if not isinstance(head, dict) or not isinstance(head.get("sha"), str) \
            or not re.fullmatch(r"[0-9a-f]{40}", head["sha"]):
        raise ValueError(f"{what} head has no commit sha")
    if pull.get("html_url") != f"https://github.com/{REPO}/pull/{number}":
        raise ValueError(f"{what} html_url does not name pull request {number}")
    return {"state": pull["state"], "merged": merged_at is not None,
            "author": _login(pull.get("user"), f"{what} author"),
            "url": pull["html_url"], "head_sha": head["sha"]}


def _gh_reviews(raw, number):
    """Validate one page of gh reviews for a pull request."""
    what = f"GitHub pull request {number} reviews response"
    batch = _loads(raw, what)
    if not isinstance(batch, list):
        raise ValueError(f"Unexpected reviews response for pull request {number}")
    for review in batch:
        if not isinstance(review, dict):
            raise ValueError(f"{what} entry is not an object")
        if review.get("state") not in REVIEW_STATES:
            raise ValueError(f"{what} entry has no known review state")
        if review.get("commit_id") is not None \
                and not isinstance(review["commit_id"], str):
            raise ValueError(f"{what} entry commit_id is not a string")
        if review.get("submitted_at") is not None:
            parse_utc(review["submitted_at"], f"{what} entry submitted_at")
        # A deleted account reviews as user: null; that is a real shape,
        # not a login, and must not crash the refresh.
        if review.get("user") is not None:
            _login(review["user"], f"{what} entry reviewer")
    return batch


def _gh_requested_reviewers(raw, number):
    """Validate one gh requested-reviewers response; return its logins.

    A missing "users" key is drift, not "nobody requested": defaulting it
    to [] would silently downgrade review-requested to no-approval.
    """
    what = f"GitHub pull request {number} requested reviewers response"
    data = _loads(raw, what)
    if not isinstance(data, dict) or not isinstance(data.get("users"), list):
        raise ValueError(f"{what} has no users list")
    return [_login(user, f"{what} user") for user in data["users"]]


def validate_ownership_snapshot(data):
    """Validate the ownership snapshot exactly as refresh_ownership writes
    it, so the reader and the writer share one contract: a snapshot the
    refresh would never produce reads as unknown instead of crashing the
    catalogue render or reporting garbage as fresh."""
    if not isinstance(data, dict) or set(data) != {
            "schema_version", "source", "fetched_at", "issues",
            "pull_requests"}:
        raise ValueError("ownership snapshot fields differ from schema 1")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("ownership snapshot schema_version is not 1")
    if not isinstance(data["source"], str) or not data["source"]:
        raise ValueError("ownership snapshot source is not a string")
    parse_utc(data["fetched_at"], "ownership snapshot fetched_at")
    for section, kind in (("issues", "issues"), ("pull_requests", "pull")):
        entries = data[section]
        if not isinstance(entries, dict):
            raise ValueError(f"ownership snapshot {section} is not an object")
        for number, entry in entries.items():
            if not isinstance(number, str) or not number.isascii() \
                    or not number.isdigit() \
                    or str(int(number)) != number or int(number) < 1:
                raise ValueError(
                    f"ownership snapshot {section} key {number!r} is not a number")
            url = f"https://github.com/{REPO}/{kind}/{number}"
            if section == "issues":
                if not isinstance(entry, dict) or set(entry) != {
                        "state", "assignees", "url"} \
                        or entry["state"] not in ("open", "closed") \
                        or not isinstance(entry["assignees"], list) \
                        or not all(isinstance(a, str) and a
                                   for a in entry["assignees"]) \
                        or entry["url"] != url:
                    raise ValueError(
                        f"ownership snapshot issue {number} entry is malformed")
            else:
                if not isinstance(entry, dict) or set(entry) != {
                        "state", "author", "url", "review_state"} \
                        or entry["state"] not in ("open", "closed", "merged") \
                        or not isinstance(entry["author"], str) \
                        or not entry["author"] \
                        or entry["url"] != url \
                        or entry["review_state"] not in SNAPSHOT_REVIEW_STATES \
                        or (entry["state"] == "merged") \
                        != (entry["review_state"] == "merged"):
                    raise ValueError(
                        f"ownership snapshot pull request {number} entry is malformed")
    return data


def parse_utc(value, field="timestamp"):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be an ISO-8601 UTC string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{field} is not valid ISO-8601: {value!r}") from error
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include an explicit timezone offset")
    return parsed.astimezone(timezone.utc)


def prerequisite_met(target_row):
    return (target_row["readiness"] == "recorded"
            and target_row["evidence_status"] == "reviewed")


def unmet_prerequisites(row, by_id):
    unmet = []
    for dep in row["dependencies"]:
        if dep["kind"] != "hard":
            continue
        target = by_id[dep["question_id"]]
        if not prerequisite_met(target):
            unmet.append({
                "question_id": dep["question_id"],
                "contract": dep["contract"],
                "condition": dep["condition"],
                "target_readiness": target["readiness"],
                "target_evidence_status": target["evidence_status"],
            })
    return unmet


def find_binary_overlaps(questions):
    overlaps = []
    seen = set()
    for idx, left in enumerate(questions):
        left_ranges = left.get("binary_ranges", [])
        if not left_ranges:
            continue
        for right in questions[idx + 1:]:
            right_ranges = right.get("binary_ranges", [])
            if not right_ranges:
                continue
            for l_range in left_ranges:
                l_start, l_end = int(l_range["start"], 16), int(l_range["end"], 16)
                for r_range in right_ranges:
                    r_start, r_end = int(r_range["start"], 16), int(r_range["end"], 16)
                    start = max(l_start, r_start)
                    end = min(l_end, r_end)
                    if start < end:
                        # A range repeated within one question (the loader
                        # accepts it) is the same shared range, not a
                        # second overlap of the same two questions.
                        key = (left["question_id"], right["question_id"],
                               start, end, l_range["purpose"],
                               r_range["purpose"])
                        if key in seen:
                            continue
                        seen.add(key)
                        overlaps.append({
                            "questions": [left["question_id"], right["question_id"]],
                            "overlap_start": hex(start),
                            "overlap_end": hex(end),
                            "purposes": [l_range["purpose"], r_range["purpose"]],
                            "independent_verification_allowed": True,
                            "review_note": (
                                "Shared binary range flagged for review; independent "
                                "verification and distinct-scope analyses remain eligible."
                            ),
                        })
    return overlaps


def find_affected_consumers(questions):
    by_id = {row["question_id"]: row for row in questions}
    dependents = {row["question_id"]: set() for row in questions}
    for row in questions:
        for dep in row["dependencies"]:
            dependents[dep["question_id"]].add(row["question_id"])
    flagged = []
    for row in questions:
        for item in row.get("contradictions", []):
            if item["status"] != "open":
                continue
            visited = set()
            queue = deque(sorted(dependents[row["question_id"]]))
            while queue:
                current = queue.popleft()
                if current in visited:
                    continue
                visited.add(current)
                for nxt in sorted(dependents[current]):
                    if nxt not in visited:
                        queue.append(nxt)
            consumers = {row["downstream_consumer"]}
            for qid in visited:
                consumers.add(by_id[qid]["downstream_consumer"])
            flagged.append({
                "source_question_id": row["question_id"],
                "contradiction_url": item["url"],
                "against_review_url": item["against_review_url"],
                "summary": item["summary"],
                "source_evidence_status_preserved": row["evidence_status"],
                "affected_question_ids": sorted(visited),
                "affected_consumers": sorted(consumers),
            })
    return flagged


def load_questions(root=ROOT):
    directory = root / "research/questions"
    schema = read_json(directory / "schema.json", root=root)
    if (set(schema.get("required", [])) != REQUIRED
            or set(schema.get("properties", {})) != (REQUIRED | OPTIONAL)):
        raise ValueError("schema.json fields differ from the executable question validator")
    inventory = read_json(root / "provenance/artifacts.json", root=root)
    component_ids = {item["id"] for item in read_json(root / "research/components.json", root=root)["components"]}
    questions = []
    for path in sorted(directory.glob("qcp-*.json")):
        row = read_json(path, root=root)
        if not isinstance(row, dict) or not (REQUIRED <= set(row) <= (REQUIRED | OPTIONAL)):
            raise ValueError(f"{path.name}: fields must include {sorted(REQUIRED)} and only optional {sorted(OPTIONAL)}")
        if (not isinstance(row["question_id"], str) or not QUESTION_ID.fullmatch(row["question_id"])
                or path.stem != row["question_id"]):
            raise ValueError(f"{path.name}: question ID does not match its filename")
        if not isinstance(row["readiness"], str) or row["readiness"] not in READINESS:
            raise ValueError(f"{path.name}: invalid readiness state")
        if not isinstance(row["evidence_status"], str) or row["evidence_status"] not in EVIDENCE_STATES:
            raise ValueError(f"{path.name}: invalid evidence status")
        if (not isinstance(row["work_type"], str)
                or row["work_type"] not in {"discovery", "reconstruction", "verification", "integration"}):
            raise ValueError(f"{path.name}: invalid work type")
        artifact = row["target"]
        if (not isinstance(artifact, dict) or set(artifact) != {"path", "sha256"}
                or artifact["path"] != "artifacts/node/115/hl-node"):
            raise ValueError(f"{path.name}: target must identify the node #115 artifact")
        pinned = next((item for item in inventory["files"] if item["path"] == artifact["path"]), None)
        if not pinned or artifact["sha256"] != pinned["sha256"]:
            raise ValueError(f"{path.name}: target digest differs from provenance/artifacts.json")
        if not isinstance(row["component"], str) or row["component"] not in component_ids:
            raise ValueError(f"{path.name}: unknown component {row['component']!r}")
        for key in ("title", "remaining_gap", "downstream_consumer"):
            if not isinstance(row[key], str) or not row[key].strip():
                raise ValueError(f"{path.name}: {key} must be a non-empty string")
        scope = row["scope"]
        if (not isinstance(scope, dict) or set(scope) != {"question", "include", "exclude"}
                or not isinstance(scope["question"], str) or not scope["question"].strip()
                or not all(isinstance(scope[key], list) and scope[key]
                           and all(isinstance(item, str) and item.strip() for item in scope[key])
                           for key in ("include", "exclude"))):
            raise ValueError(f"{path.name}: question and non-empty include/exclude boundaries are required")
        if (not isinstance(row["acceptance_requirements"], list) or not row["acceptance_requirements"]
                or not all(isinstance(item, str) and item.strip() for item in row["acceptance_requirements"])):
            raise ValueError(f"{path.name}: acceptance requirements are required")
        if (not isinstance(row["required_capabilities"], list) or not row["required_capabilities"]
                or not all(isinstance(item, str) and item.strip() for item in row["required_capabilities"])):
            raise ValueError(f"{path.name}: required capabilities are required")
        if (not isinstance(row["prior_attempts"], list) or not isinstance(row["evidence_review"], list)
                or not isinstance(row["dependencies"], list)):
            raise ValueError(f"{path.name}: attempts and evidence must be lists")
        for attempt in row["prior_attempts"]:
            if (not isinstance(attempt, dict) or set(attempt) != {"url", "relation"}
                    or not isinstance(attempt["url"], str) or not PR_REF.fullmatch(attempt["url"])
                    or not isinstance(attempt["relation"], str) or not attempt["relation"].strip()):
                raise ValueError(f"{path.name}: invalid prior pull request reference")
        if (not isinstance(row["linked_issue"], dict) or set(row["linked_issue"]) != {"url", "purpose"}
                or not isinstance(row["linked_issue"].get("url"), str)
                or not isinstance(row["linked_issue"].get("purpose"), str)
                or not row["linked_issue"]["purpose"].strip()):
            raise ValueError(f"{path.name}: linked issue and purpose are required")
        if not ISSUE_REF.fullmatch(row["linked_issue"]["url"]):
            raise ValueError(f"{path.name}: invalid linked issue URL")
        review_urls = set()
        for review in row["evidence_review"]:
            if (not isinstance(review, dict) or set(review) != {"url", "decision"}
                    or not isinstance(review["url"], str) or not PR_REF.fullmatch(review["url"])
                    or not isinstance(review["decision"], str) or not review["decision"].strip()):
                raise ValueError(f"{path.name}: invalid evidence review reference")
            review_urls.add(review["url"])
        if row["evidence_status"] == "reviewed" and not row["evidence_review"]:
            raise ValueError(f"{path.name}: reviewed evidence requires at least one evidence review reference")
        if row["pilot_issue"] != "https://github.com/lalalune/hyperliquid-source/issues/5391":
            raise ValueError(f"{path.name}: pilot issue must reference #5391")
        seen_deps = set()
        for dep in row["dependencies"]:
            if (not isinstance(dep, dict) or set(dep) != {"question_id", "kind", "contract", "condition"}
                    or not isinstance(dep["kind"], str) or dep["kind"] not in {"hard", "soft"}
                    or not all(isinstance(dep[key], str) and dep[key].strip()
                               for key in ("question_id", "contract", "condition"))):
                raise ValueError(f"{path.name}: invalid dependency contract")
            if dep["question_id"] == row["question_id"]:
                raise ValueError(f"{path.name}: question cannot depend on itself")
            if dep["question_id"] in seen_deps:
                raise ValueError(f"{path.name}: duplicate dependency {dep['question_id']}")
            seen_deps.add(dep["question_id"])
        if "binary_ranges" in row:
            if not isinstance(row["binary_ranges"], list):
                raise ValueError(f"{path.name}: binary_ranges must be a list")
            for entry in row["binary_ranges"]:
                if (not isinstance(entry, dict) or set(entry) != {"start", "end", "purpose"}
                        or not isinstance(entry["start"], str) or not HEX_ADDR.fullmatch(entry["start"])
                        or not isinstance(entry["end"], str) or not HEX_ADDR.fullmatch(entry["end"])
                        or not isinstance(entry["purpose"], str) or not entry["purpose"].strip()):
                    raise ValueError(f"{path.name}: invalid binary range entry")
                if int(entry["start"], 16) >= int(entry["end"], 16):
                    raise ValueError(f"{path.name}: binary range start must be less than end")
        if "contradictions" in row:
            if not isinstance(row["contradictions"], list):
                raise ValueError(f"{path.name}: contradictions must be a list")
            for item in row["contradictions"]:
                req_c = {"url", "summary", "against_review_url", "status"}
                opt_c = {"resolution_review_url"}
                if (not isinstance(item, dict) or not (req_c <= set(item) <= (req_c | opt_c))
                        or not isinstance(item["url"], str)
                        or not (PR_REF.fullmatch(item["url"]) or ISSUE_REF.fullmatch(item["url"]))
                        or not isinstance(item["summary"], str) or not item["summary"].strip()
                        or not isinstance(item["against_review_url"], str)
                        or not PR_REF.fullmatch(item["against_review_url"])
                        or item["status"] not in {"open", "resolved"}):
                    raise ValueError(f"{path.name}: invalid contradiction entry")
                resolution = item.get("resolution_review_url")
                if item["status"] == "open":
                    if resolution is not None:
                        raise ValueError(f"{path.name}: open contradiction cannot set resolution_review_url")
                    if item["against_review_url"] not in review_urls:
                        raise ValueError(
                            f"{path.name}: open contradiction must preserve the accepted evidence review "
                            f"{item['against_review_url']}"
                        )
                elif not isinstance(resolution, str) or not PR_REF.fullmatch(resolution):
                    raise ValueError(
                        f"{path.name}: resolved contradiction requires a pull request resolution_review_url"
                    )
        questions.append(row)
    ids = [row["question_id"] for row in questions]
    if len(questions) != 5 or len(set(ids)) != len(ids):
        raise ValueError("the checkpoint/replay pilot must contain exactly five unique records")
    known = set(ids)
    by_id = {row["question_id"]: row for row in questions}
    graph = {}
    for row in questions:
        graph[row["question_id"]] = []
        for dep in row["dependencies"]:
            if dep["question_id"] not in known:
                raise ValueError(f"{row['question_id']}: missing dependency {dep['question_id']}")
            if dep["kind"] == "hard":
                graph[row["question_id"]].append(dep["question_id"])
    visiting, visited = set(), set()

    def visit(question_id):
        if question_id in visiting:
            raise ValueError(f"hard dependency cycle includes {question_id}")
        if question_id in visited:
            return
        visiting.add(question_id)
        for dependency in graph[question_id]:
            visit(dependency)
        visiting.remove(question_id)
        visited.add(question_id)

    for question_id in ids:
        visit(question_id)
    for row in questions:
        if row["readiness"] == "ready":
            unmet = unmet_prerequisites(row, by_id)
            if unmet:
                names = ", ".join(item["question_id"] for item in unmet)
                raise ValueError(f"{row['question_id']}: ready question has unmet hard prerequisites: {names}")
    return questions


def record_contradiction(root, question_id, *, url, summary, against_review_url):
    """Link a contradictory finding without modifying accepted evidence status or reviews."""
    path = root / "research/questions" / f"{question_id}.json"
    row = read_json(path, root=root)
    review_urls = {entry["url"] for entry in row.get("evidence_review", [])}
    if against_review_url not in review_urls:
        raise ValueError(f"{question_id}: against_review_url {against_review_url} is not in evidence_review")
    contradictions = list(row.get("contradictions", []))
    contradictions.append({
        "url": url,
        "summary": summary,
        "against_review_url": against_review_url,
        "status": "open",
    })
    row["contradictions"] = contradictions
    path.write_text(_exact_json_text(row, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    return load_questions(root)


def validate_reservations(data, known_question_ids, now=None):
    """Validate coordinator reservation grants and single-active-grant serialization."""
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("reservation ledger requires schema_version 1")
    coordinator = data.get("coordinator")
    if not isinstance(coordinator, str) or not coordinator.strip():
        raise ValueError("reservation ledger requires a non-empty coordinator")
    parse_utc(data.get("updated_at"), "updated_at")
    grants = data.get("grants")
    if not isinstance(grants, list):
        raise ValueError("reservation ledger grants must be a list")
    by_question = {}
    for grant in grants:
        if not isinstance(grant, dict) or set(grant) != GRANT_FIELDS:
            raise ValueError(f"reservation grant fields must be exactly {sorted(GRANT_FIELDS)}")
        qid = grant["question_id"]
        if not isinstance(qid, str) or qid not in known_question_ids:
            raise ValueError(f"reservation grant references unknown question {qid!r}")
        for key in ("definition_revision", "owner"):
            if not isinstance(grant[key], str) or not grant[key].strip():
                raise ValueError(f"{qid}: {key} must be a non-empty string")
        rev = grant["reservation_revision"]
        if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
            raise ValueError(f"{qid}: reservation_revision must be a positive integer")
        granted_dt = parse_utc(grant["granted_at"], f"{qid}.granted_at")
        expires_dt = parse_utc(grant["expires_at"], f"{qid}.expires_at")
        if granted_dt >= expires_dt:
            raise ValueError(f"{qid}: expires_at must be later than granted_at")
        if not isinstance(grant["handoff_url"], str) or not GITHUB_WORK_REF.fullmatch(grant["handoff_url"]):
            raise ValueError(f"{qid}: invalid handoff_url")
        sup = grant["supersedes"]
        if sup is not None and (not isinstance(sup, int) or isinstance(sup, bool) or sup < 1 or sup >= rev):
            raise ValueError(f"{qid}: supersedes must be null or an earlier reservation_revision")
        prior_work = grant["prior_work"]
        if (not isinstance(prior_work, list)
                or not all(isinstance(u, str) and GITHUB_WORK_REF.fullmatch(u) for u in prior_work)):
            raise ValueError(f"{qid}: prior_work must be a list of repository issue/PR URLs")
        by_question.setdefault(qid, []).append((grant, granted_dt, expires_dt))

    check_now = parse_utc(now, "now") if isinstance(now, str) else now
    for qid, entries in by_question.items():
        by_rev = {}
        for grant, granted_dt, expires_dt in entries:
            rev = grant["reservation_revision"]
            if rev in by_rev:
                raise ValueError(f"{qid}: duplicate reservation_revision {rev}")
            by_rev[rev] = (grant, granted_dt, expires_dt)
        superseded = set()
        for grant, _, _ in entries:
            sup = grant["supersedes"]
            if sup is None:
                continue
            if sup not in by_rev:
                raise ValueError(f"{qid}: supersedes unknown reservation_revision {sup}")
            if sup in superseded:
                raise ValueError(f"{qid}: reservation_revision {sup} cannot be superseded more than once")
            superseded.add(sup)
            prior_grant = by_rev[sup][0]
            if prior_grant["owner"] != grant["owner"]:
                required_links = set(prior_grant["prior_work"]) | {prior_grant["handoff_url"]}
                if not required_links.issubset(set(grant["prior_work"])):
                    raise ValueError(
                        f"{qid}: reassignment from @{prior_grant['owner']} to @{grant['owner']} "
                        "must preserve prior handoff and prior_work links"
                    )
        # Concurrent active grants check: across all non-superseded grants, no two may overlap in time.
        active_candidates = [
            (grant, granted_dt, expires_dt)
            for grant, granted_dt, expires_dt in entries
            if grant["reservation_revision"] not in superseded
        ]
        probe_times = [granted_dt for _, granted_dt, _ in active_candidates]
        if check_now is not None:
            probe_times.append(check_now)
        for probe in probe_times:
            concurrent = [
                grant["reservation_revision"]
                for grant, granted_dt, expires_dt in active_candidates
                if granted_dt <= probe < expires_dt
            ]
            if len(concurrent) > 1:
                raise ValueError(
                    f"{qid}: concurrent active reservation grants are forbidden (revisions {sorted(concurrent)})"
                )
    return data


def active_reservations(data, known_question_ids, now=None):
    """Resolve active or unclaimed status per question from a validated coordinator ledger."""
    validate_reservations(data, known_question_ids, now=now)
    ref = parse_utc(now, "now") if isinstance(now, str) else (now or parse_utc(data["updated_at"], "updated_at"))
    as_of = ref.isoformat().replace("+00:00", "Z")
    superseded = {
        (grant["question_id"], grant["supersedes"])
        for grant in data["grants"]
        if grant["supersedes"] is not None
    }
    resolved = {qid: {"status": "unclaimed", "as_of": as_of} for qid in sorted(known_question_ids)}
    for grant in data["grants"]:
        qid = grant["question_id"]
        if (qid, grant["reservation_revision"]) in superseded:
            continue
        if parse_utc(grant["granted_at"]) <= ref < parse_utc(grant["expires_at"]):
            resolved[qid] = {
                "status": "reserved",
                "owner": grant["owner"],
                "reservation_revision": grant["reservation_revision"],
                "definition_revision": grant["definition_revision"],
                "granted_at": grant["granted_at"],
                "expires_at": grant["expires_at"],
                "handoff_url": grant["handoff_url"],
                "prior_work": list(grant["prior_work"]),
            }
    return resolved


def grant_reservation(ledger, *, question_id, definition_revision, owner, granted_at,
                      expires_at, handoff_url, known_question_ids, supersedes=None):
    """Serialize a coordinator reservation grant; rejects concurrent active claims."""
    validate_reservations(ledger, known_question_ids)
    if question_id not in known_question_ids:
        raise ValueError(f"unknown question {question_id!r}")
    granted_dt = parse_utc(granted_at, "granted_at")
    expires_dt = parse_utc(expires_at, "expires_at")
    if granted_dt >= expires_dt:
        raise ValueError("expires_at must be later than granted_at")
    q_grants = [g for g in ledger["grants"] if g["question_id"] == question_id]
    superseded = {g["supersedes"] for g in q_grants if g["supersedes"] is not None}
    active = [
        g for g in q_grants
        if g["reservation_revision"] not in superseded
        and parse_utc(g["granted_at"]) <= granted_dt < parse_utc(g["expires_at"])
    ]
    if active and supersedes is None:
        current = active[0]
        raise ValueError(
            f"{question_id}: active reservation rev {current['reservation_revision']} by "
            f"@{current['owner']} already exists; concurrent claim rejected"
        )
    prior_work = []
    if supersedes is not None:
        prior = next((g for g in q_grants if g["reservation_revision"] == supersedes), None)
        if prior is None:
            raise ValueError(f"{question_id}: supersedes unknown revision {supersedes}")
        if supersedes in superseded:
            raise ValueError(f"{question_id}: revision {supersedes} is already superseded")
        for link in [*prior["prior_work"], prior["handoff_url"]]:
            if link not in prior_work:
                prior_work.append(link)
    next_rev = max((g["reservation_revision"] for g in q_grants), default=0) + 1
    grant = {
        "question_id": question_id,
        "definition_revision": definition_revision,
        "owner": owner,
        "reservation_revision": next_rev,
        "granted_at": granted_at,
        "expires_at": expires_at,
        "handoff_url": handoff_url,
        "supersedes": supersedes,
        "prior_work": prior_work,
    }
    candidate = {
        **ledger,
        "updated_at": granted_at,
        "grants": [*ledger["grants"], grant],
    }
    validate_reservations(candidate, known_question_ids, now=granted_dt)
    ledger["updated_at"] = candidate["updated_at"]
    ledger["grants"].append(grant)
    return grant


def renew_reservation(ledger, *, question_id, reservation_revision, new_expires_at,
                      now, known_question_ids, handoff_url=None):
    """Extend an active reservation; rejects self-renewal of expired or superseded grants."""
    validate_reservations(ledger, known_question_ids)
    q_grants = [g for g in ledger["grants"] if g["question_id"] == question_id]
    superseded = {g["supersedes"] for g in q_grants if g["supersedes"] is not None}
    target = next((g for g in q_grants if g["reservation_revision"] == reservation_revision), None)
    if target is None:
        raise ValueError(f"{question_id}: reservation rev {reservation_revision} not found")
    if reservation_revision in superseded:
        raise ValueError(
            f"{question_id}: superseded reservation rev {reservation_revision} cannot renew itself; "
            "request a new coordinator grant"
        )
    now_dt = parse_utc(now, "now")
    old_exp = parse_utc(target["expires_at"], "expires_at")
    if now_dt >= old_exp:
        raise ValueError(
            f"{question_id}: expired reservation rev {reservation_revision} cannot renew itself; "
            "request a new coordinator grant"
        )
    new_exp = parse_utc(new_expires_at, "new_expires_at")
    if new_exp <= old_exp:
        raise ValueError("new_expires_at must extend expires_at")
    updated = dict(target, expires_at=new_expires_at)
    if handoff_url is not None:
        updated["handoff_url"] = handoff_url
    candidate_grants = [
        updated if (g["question_id"] == question_id and g["reservation_revision"] == reservation_revision) else g
        for g in ledger["grants"]
    ]
    candidate = {**ledger, "updated_at": now, "grants": candidate_grants}
    validate_reservations(candidate, known_question_ids, now=now_dt)
    target.update(updated)
    ledger["updated_at"] = now
    return target


def reassign_reservation(ledger, *, question_id, new_owner, definition_revision,
                         granted_at, expires_at, handoff_url, known_question_ids):
    """Reassign a question to a new owner, superseding the prior grant and preserving prior work."""
    q_grants = [g for g in ledger["grants"] if g["question_id"] == question_id]
    if not q_grants:
        raise ValueError(f"{question_id}: no existing reservation to reassign")
    latest = max(q_grants, key=lambda g: g["reservation_revision"])
    return grant_reservation(
        ledger,
        question_id=question_id,
        definition_revision=definition_revision,
        owner=new_owner,
        granted_at=granted_at,
        expires_at=expires_at,
        handoff_url=handoff_url,
        known_question_ids=known_question_ids,
        supersedes=latest["reservation_revision"],
    )


def read_reservations(root, known_question_ids):
    path = root / "research/questions/reservations.json"
    if not path.is_file():
        return None
    try:
        data = read_json(path, root=root)
        return validate_reservations(data, known_question_ids)
    except ValueError:
        return None


def reservation_state(root, known_question_ids, now=None):
    path = root / "research/questions/reservations.json"
    if not path.is_file():
        return None, "unknown (no coordinator grants are stored)"
    data = read_reservations(root, known_question_ids)
    if data is None:
        return None, "unknown (malformed coordinator reservation ledger)"
    ref = parse_utc(now, "now") if isinstance(now, str) else (now or datetime.now(timezone.utc))
    updated = parse_utc(data["updated_at"], "updated_at")
    age = (ref - updated).total_seconds()
    if age < 0 or age > SNAPSHOT_MAX_AGE_SECONDS:
        return None, f"unknown (coordinator reservation ledger stale; updated {data['updated_at']})"
    resolved = active_reservations(data, known_question_ids, now=ref)
    return resolved, f"coordinator @{data['coordinator']} ledger updated {data['updated_at']} (fresh for 30 minutes)"


def refresh_ownership(root=ROOT):
    questions = load_questions(root)
    # The questions are the authority for which issues carry ownership context.
    # Derive the snapshot set from their links instead of a fixed pair, so a
    # newly linked issue is fetched rather than silently shown as unknown.
    issues = set()
    for row in questions:
        for value in (row["linked_issue"]["url"], row["pilot_issue"]):
            match = ISSUE_REF.fullmatch(value)
            if match:
                issues.add(match.group(1))
    pulls = {match.group(1) for row in questions for attempt in row["prior_attempts"]
             if (match := PR_REF.fullmatch(attempt["url"]))}
    result = {"schema_version": 1, "source": "GitHub REST API via gh", "fetched_at":
              datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
              "issues": {}, "pull_requests": {}}
    for number in sorted(issues):
        raw = subprocess.check_output(["gh", "api", f"repos/{REPO}/issues/{number}"], text=True)
        result["issues"][number] = _gh_issue(raw, number)
    for number in sorted(pulls, key=int):
        raw = subprocess.check_output(["gh", "api", f"repos/{REPO}/pulls/{number}"], text=True)
        pull = _gh_pull(raw, number)
        # The reviews endpoint caps a page at 100 entries; a prior-attempt
        # PR with more reviews would otherwise lose its latest current-head
        # decision and be reported with a stale review state.
        reviews = []
        page = 1
        while True:
            suffix = "?per_page=100" if page == 1 else f"?per_page=100&page={page}"
            reviews_raw = subprocess.check_output(
                ["gh", "api", f"repos/{REPO}/pulls/{number}/reviews{suffix}"], text=True)
            batch = _gh_reviews(reviews_raw, number)
            reviews.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        latest_by_reviewer = {}
        for review in reviews:
            if review.get("commit_id") == pull["head_sha"]:
                login = review["user"]["login"] if review.get("user") else None
                if login and (login not in latest_by_reviewer or
                              (review.get("submitted_at") or "") > (latest_by_reviewer[login].get("submitted_at") or "")):
                    latest_by_reviewer[login] = review
        current_states = {review.get("state") for review in latest_by_reviewer.values()}
        requested_raw = subprocess.check_output(["gh", "api", f"repos/{REPO}/pulls/{number}/requested_reviewers"], text=True)
        requested = _gh_requested_reviewers(requested_raw, number)
        if pull["merged"]:
            review_state = "merged"
        elif "CHANGES_REQUESTED" in current_states:
            review_state = "changes-requested"
        elif requested:
            review_state = "review-requested"
        elif "APPROVED" in current_states:
            review_state = "approved-on-current-head"
        else:
            review_state = "no-approval-on-current-head"
        result["pull_requests"][number] = {
            "state": "merged" if pull["merged"] else pull["state"],
            "author": pull["author"], "url": pull["url"],
            "review_state": review_state,
        }
    # Every response is validated above and the assembled snapshot is
    # checked against the reader's contract before anything is written,
    # so a refused refresh leaves the previous snapshot byte-unchanged.
    validate_ownership_snapshot(result)
    path = root / "research/questions/ownership-snapshot.json"
    path.write_text(_exact_json_text(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Fetched read-only GitHub ownership context for {len(issues)} issues and {len(pulls)} pull requests.")


def read_ownership_snapshot(root):
    path = root / "research/questions/ownership-snapshot.json"
    if not path.is_file():
        return None
    try:
        return validate_ownership_snapshot(read_json(path, root=root))
    except ValueError:
        return None


def snapshot_state(root):
    data = read_ownership_snapshot(root)
    if data is None:
        return None, "unknown (no valid ownership snapshot)"
    fetched = datetime.fromisoformat(data["fetched_at"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - fetched).total_seconds()
    if age < 0 or age > SNAPSHOT_MAX_AGE_SECONDS:
        return None, f"unknown (ownership snapshot stale; fetched {data['fetched_at']})"
    return data, f"read-only GitHub snapshot fetched {data['fetched_at']} (fresh for 30 minutes)"


def _format_reservation_line(qid, resolved_reservations):
    if resolved_reservations is None:
        return "Reservation: **unknown** (unavailable — no valid coordinator ledger stored)"
    entry = resolved_reservations[qid]
    if entry["status"] == "reserved":
        return (
            f"Reservation: **reserved** by @{entry['owner']} "
            f"(rev {entry['reservation_revision']}, expires {entry['expires_at']}, "
            f"handoff: {entry['handoff_url']})"
        )
    return f"Reservation: **unclaimed** (no active coordinator grant as of {entry['as_of']})"


def _format_attempt(attempt, snapshot):
    number = PR_REF.fullmatch(attempt["url"]).group(1)
    pull = snapshot["pull_requests"].get(number) if snapshot else None
    if pull and pull["state"] == "merged":
        label = f"merged attempt by @{pull['author']} as of {snapshot['fetched_at']}"
    elif pull:
        label = f"{pull['state']} attempt by @{pull['author']}; {pull['review_state']} as of {snapshot['fetched_at']}"
    else:
        label = "ownership unknown"
    return f"[{number}]({attempt['url']}) — {attempt['relation']} ({label})."


def render_task_context(question_id, root=ROOT):
    """Generate a compact self-contained task brief for a contributor unfamiliar with the pilot."""
    questions = load_questions(root)
    by_id = {row["question_id"]: row for row in questions}
    if question_id not in by_id:
        raise ValueError(f"unknown question {question_id!r}")
    row = by_id[question_id]
    snapshot = read_ownership_snapshot(root)
    ledger = read_reservations(root, set(by_id))
    resolved = active_reservations(ledger, set(by_id)) if ledger else None
    overlaps = [o for o in find_binary_overlaps(questions) if question_id in o["questions"]]
    contradictions = [
        c for c in find_affected_consumers(questions)
        if c["source_question_id"] == question_id or question_id in c["affected_question_ids"]
    ]
    unmet = unmet_prerequisites(row, by_id)
    lines = [
        f"# Task context: {row['question_id']}",
        "",
        f"- Title: {row['title']}",
        f"- Target: `{row['target']['path']}` (SHA-256 `{row['target']['sha256']}`)",
        f"- Component: `{row['component']}`; work type: {row['work_type']}; readiness: **{row['readiness']}**; evidence: **{row['evidence_status']}**.",
        f"- {_format_reservation_line(question_id, resolved)}",
        f"- Linked issue: [{row['linked_issue']['url'].rsplit('/', 1)[-1]}]({row['linked_issue']['url']}) — {row['linked_issue']['purpose']}",
        f"- Question: {row['scope']['question']}",
        f"- Include: {'; '.join(row['scope']['include'])}",
        f"- Exclude (stopping conditions): {'; '.join(row['scope']['exclude'])}",
        f"- Remaining gap: {row['remaining_gap']}",
        f"- Required capabilities: {'; '.join(row['required_capabilities'])}",
        f"- Downstream consumer: {row['downstream_consumer']}",
        "- Prior attempts:",
        *[f"  - {_format_attempt(attempt, snapshot)}" for attempt in row["prior_attempts"]],
    ]
    if not row["prior_attempts"]:
        lines.append("  - None recorded.")
    lines.append("- Dependencies:")
    if not row["dependencies"]:
        lines.append("  - None.")
    for dep in row["dependencies"]:
        target = by_id[dep["question_id"]]
        if dep["kind"] == "hard":
            state = "MET" if prerequisite_met(target) else "UNMET"
            lines.append(
                f"  - [{state}] Hard `{dep['question_id']}` ({target['readiness']}/{target['evidence_status']}): "
                f"{dep['contract']} — {dep['condition']}"
            )
        else:
            lines.append(
                f"  - [SOFT] `{dep['question_id']}` ({target['readiness']}/{target['evidence_status']}): "
                f"{dep['contract']} — {dep['condition']}"
            )
    if unmet:
        lines.append(f"- Blocking unmet hard prerequisites: {', '.join(u['question_id'] for u in unmet)}")
    lines.append("- Evidence review:")
    if not row["evidence_review"]:
        lines.append("  - None recorded.")
    for rev in row["evidence_review"]:
        lines.append(f"  - [{rev['url'].rsplit('/', 1)[-1]}]({rev['url']}) — {rev['decision']}")
    lines.append("- Acceptance requirements:")
    lines.extend(f"  - {item}" for item in row["acceptance_requirements"])
    if row.get("binary_ranges"):
        lines.append("- Binary ranges:")
        for br in row["binary_ranges"]:
            lines.append(f"  - `{br['start']}..{br['end']}` — {br['purpose']}")
    if overlaps:
        lines.append("- Overlapping binary ranges (independent verification allowed):")
        for ov in overlaps:
            lines.append(f"  - `{' <-> '.join(ov['questions'])}` on `{ov['overlap_start']}..{ov['overlap_end']}`: {ov['review_note']}")
    if contradictions:
        lines.append("- Open contradictions requiring reassessment:")
        for c in contradictions:
            lines.append(
                f"  - Source `{c['source_question_id']}` via {c['contradiction_url']} "
                f"(against {c['against_review_url']}): {c['summary']}"
            )
    return "\n".join(lines) + "\n"


def render_question_catalogue(root=ROOT):
    questions = load_questions(root)
    by_id = {row["question_id"]: row for row in questions}
    known_ids = set(by_id)
    snapshot = read_ownership_snapshot(root)
    ledger = read_reservations(root, known_ids)
    resolved_reservations = active_reservations(ledger, known_ids) if ledger else None
    overlaps = find_binary_overlaps(questions)
    affected_consumers = find_affected_consumers(questions)
    reassessment_by_qid = {}
    for item in affected_consumers:
        for qid in [item["source_question_id"], *item["affected_question_ids"]]:
            reassessment_by_qid.setdefault(qid, []).append(item)

    prerequisites_summary = {}
    for row in questions:
        unmet = unmet_prerequisites(row, by_id)
        met = [
            {"question_id": dep["question_id"], "contract": dep["contract"], "condition": dep["condition"]}
            for dep in row["dependencies"]
            if dep["kind"] == "hard" and prerequisite_met(by_id[dep["question_id"]])
        ]
        prerequisites_summary[row["question_id"]] = {"unmet": unmet, "met": met}

    freshness = (f"historical read-only GitHub context fetched {snapshot['fetched_at']}; "
                 "treat as stale after 30 minutes and run `python3 tools/question_registry.py --status`") if snapshot else "unknown (no valid ownership snapshot)"
    reservation_summary = (
        f"coordinator @{ledger['coordinator']} ledger updated {ledger['updated_at']}; "
        "treat as stale after 30 minutes and run `python3 tools/question_registry.py --status`"
    ) if ledger else "unknown (no coordinator ledger stored)"

    generated = {
        "schema_version": 1,
        "target": questions[0]["target"],
        "ownership_freshness": freshness,
        "reservation_status": reservation_summary,
        "prerequisites_summary": prerequisites_summary,
        "binary_overlaps": overlaps,
        "contradictions_reassessment": affected_consumers,
        "questions": questions,
    }
    if snapshot:
        generated["ownership_snapshot"] = snapshot
    if resolved_reservations is not None:
        generated["reservations"] = resolved_reservations

    md = ["# Checkpoint/replay question pilot", "",
          "Generated by `make catalogue` from `research/questions/qcp-*.json`. Readiness, evidence status, and reservation are separate; none sets a component gate.", "",
          f"GitHub ownership: **{freshness}**. PR authorship is evidence of an open attempt, not a task reservation. When reservation state is unavailable, it is shown as unknown.", ""]
    for status, heading in (("ready", "Ready"), ("recorded", "Evidence-recorded"),
                            ("in-progress", "In progress"), ("blocked", "Blocked")):
        md.extend([f"## {heading}", ""])
        rows = [row for row in questions if row["readiness"] == status]
        if not rows:
            md.append("None currently identified.")
        for row in rows:
            qid = row["question_id"]
            md.extend([f"### {qid}: {row['title']}", "",
                       f"- Component: `{row['component']}`; work type: {row['work_type']}; readiness: **{status}**; evidence: **{row['evidence_status']}**.",
                       f"- {_format_reservation_line(qid, resolved_reservations)}",
                       f"- Linked issue: [#{row['linked_issue']['url'].rsplit('/', 1)[-1]}]({row['linked_issue']['url']}) — {row['linked_issue']['purpose']}",
                       f"- Question: {row['scope']['question']}",
                       f"- Scope include: {'; '.join(row['scope']['include'])}",
                       f"- Scope exclude: {'; '.join(row['scope']['exclude'])}",
                       f"- Remaining gap: {row['remaining_gap']}",
                       f"- Required capabilities: {'; '.join(row['required_capabilities'])}",
                       f"- Downstream consumer: {row['downstream_consumer']}"])
            if row.get("binary_ranges"):
                spans = ", ".join(f"`{r['start']}..{r['end']}` ({r['purpose']})" for r in row["binary_ranges"])
                md.append(f"- Binary ranges: {spans}")
            for attempt in row["prior_attempts"]:
                md.append(f"- Prior attempt: {_format_attempt(attempt, snapshot)}")
            for rev in row["evidence_review"]:
                md.append(f"- Evidence review: [#{rev['url'].rsplit('/', 1)[-1]}]({rev['url']}) — {rev['decision']}")
            for dep in row["dependencies"]:
                target = by_id[dep["question_id"]]
                if dep["kind"] == "hard":
                    if prerequisite_met(target):
                        md.append(f"- Met hard prerequisite `{dep['question_id']}` (recorded/reviewed): {dep['condition']}")
                    else:
                        md.append(
                            f"- Unmet hard prerequisite `{dep['question_id']}` "
                            f"({target['readiness']}/{target['evidence_status']}): {dep['condition']}"
                        )
                else:
                    md.append(
                        f"- Soft dependency `{dep['question_id']}` "
                        f"({target['readiness']}/{target['evidence_status']}): {dep['condition']}"
                    )
            for item in reassessment_by_qid.get(qid, []):
                md.append(
                    f"- Reassessment flagged by contradiction {item['contradiction_url']} "
                    f"(source `{item['source_question_id']}`, accepted evidence preserved): {item['summary']}"
                )
            md.extend(["- Acceptance:", *[f"  - {item}" for item in row["acceptance_requirements"]], ""])

    md.extend(["## Reserved and review-needed", ""])
    if resolved_reservations is None:
        md.append(
            "Reservation: **unknown** until a maintainer-designated coordinator records a grant. "
            "An open PR and its author are shown as an attempt, not a task reservation."
        )
    else:
        md.append(f"Reservation ledger: **{reservation_summary}**.")
        for qid, entry in resolved_reservations.items():
            if entry["status"] == "reserved":
                md.append(
                    f"- `{qid}`: **reserved** by @{entry['owner']} (rev {entry['reservation_revision']}, "
                    f"expires {entry['expires_at']})."
                )
            else:
                md.append(f"- `{qid}`: **unclaimed** as of {entry['as_of']}.")
    md.extend(["",
               "Review state: the snapshot records current-head approvals, requested reviewers, and changes requested. A missing or stale snapshot means review state is **unknown**, not unreviewed.", "",
               "Review-needed attempts:", ""])
    pending_review = []
    if snapshot:
        for number, pull in snapshot["pull_requests"].items():
            if pull["state"] == "open" and pull["review_state"] != "approved-on-current-head":
                pending_review.append(f"- [#{number}]({pull['url']}) — {pull['review_state']} as of {snapshot['fetched_at']}.")
    attempt_ids = {attempt["url"].rsplit("/", 1)[-1]
                   for row in questions for attempt in row["prior_attempts"]}
    md.extend(pending_review)
    if not snapshot or attempt_ids.difference(snapshot["pull_requests"]):
        md.append("- Unknown for attempts missing from the snapshot; refresh the GitHub snapshot.")
    elif not pending_review:
        md.append(f"- No linked attempts awaited review as of {snapshot['fetched_at']}.")

    md.extend(["", "## Overlaps and contradictions", ""])
    if overlaps:
        md.append("Overlapping binary ranges (flagged for review; independent verification remains eligible):")
        for ov in overlaps:
            md.append(
                f"- `{ov['questions'][0]}` <-> `{ov['questions'][1]}` on `{ov['overlap_start']}..{ov['overlap_end']}` "
                f"({ov['purposes'][0]}; {ov['purposes'][1]})."
            )
    else:
        md.append("- No overlapping binary ranges recorded.")
    if affected_consumers:
        md.append("")
        md.append("Open contradictions flagging downstream reassessment (accepted evidence preserved):")
        for item in affected_consumers:
            affected = ", ".join(f"`{q}`" for q in item["affected_question_ids"]) or "none"
            md.append(
                f"- `{item['source_question_id']}` ({item['contradiction_url']} against {item['against_review_url']}): "
                f"{item['summary']} — affected dependent questions: {affected}."
            )
    else:
        md.append("- No open contradictions requiring reassessment.")

    md.extend(["",
               "## Reservation protocol", "",
               "The pilot defines task scope and dependencies; it does not grant reservations. A maintainer must designate one coordinator before claims become active. Only that coordinator may serialize grants and update the linked GitHub issue. Each grant records the question ID and definition revision, owner, reservation revision, UTC grant and expiry, progress handoff, and superseded reservation. Expired or superseded grants require a new coordinator decision. If the coordinator or ownership lookup is unavailable, the view says **unknown**; absence of an assignment is not treated as proof of no work.", "",
               "Overlapping binary ranges remain eligible for explicitly independent verification. Contradictory evidence is linked for review; it does not silently overwrite an accepted finding.", ""])
    return json.dumps(generated, indent=2) + "\n", "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh-ownership", action="store_true",
                        help="read current issue/PR metadata with gh; never writes to GitHub")
    parser.add_argument("--status", action="store_true",
                        help="report whether the saved ownership snapshot and reservation ledger are fresh")
    parser.add_argument("--context", metavar="QUESTION_ID",
                        help="print a compact task context for one pilot question")
    args = parser.parse_args()
    try:
        if args.refresh_ownership:
            refresh_ownership()
        elif args.status:
            questions = load_questions(ROOT)
            _, res_freshness = reservation_state(ROOT, {q["question_id"] for q in questions})
            _, snap_freshness = snapshot_state(ROOT)
            print(f"Reservation status: {res_freshness}. Ownership context: {snap_freshness}.")
        elif args.context:
            print(render_task_context(args.context, ROOT), end="")
        else:
            questions = load_questions()
            overlaps = find_binary_overlaps(questions)
            contradictions = find_affected_consumers(questions)
            print(
                f"Validated {len(questions)} node #115 checkpoint/replay questions, "
                f"dependency graph, {len(overlaps)} binary overlap(s), and {len(contradictions)} open contradiction(s)."
            )
    except (ValueError, subprocess.CalledProcessError, FileNotFoundError) as error:
        print(f"question registry: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
