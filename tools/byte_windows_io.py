"""Replace byte-window entries by id in the sharded research/byte-windows.json registry.

Windows live in the shard files listed under "shards" or in the inline "windows"
list of the index. replace_windows() rewrites each entry in place, in the file
that holds it, keeping the compact formats written by tools/shard_byte_windows.py.

The writer applies the same registry contract as the reader
(tools/byte_progress.py load_registry): every file it touches must resolve
inside the repository, JSON objects may not repeat a key, "shards" is a list
of unique repo-relative paths, "windows"/"data_windows" are lists, a recorded
"schema_version" is 1, and every window row is an object with a string id.
One shared validator checks the index and every shard before anything is
written, so a malformed registry is refused whole instead of being partially
rewritten, silently dropping the rows a repeated key shadowed, or writing
through a shard path that leaves the repository.
"""
import json


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

from pathlib import Path

REGISTRY = "research/byte-windows.json"


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in byte registry: %r" % (key,))
        result[key] = value
    return result


def _contained_file(root, relative, what):
    """Resolve a registry path, refusing anything outside the repository.

    Absolute paths, ".." spellings and symlinks are all judged by where
    they resolve, matching load_registry's read side; the writer must not
    rewrite a file the reader would refuse to read.
    """
    if not isinstance(relative, (str, Path)) or not str(relative):
        raise ValueError("%s is not a registry path: %r" % (what, relative))
    candidate = (root / relative).resolve()
    if candidate == root or not candidate.is_relative_to(root):
        raise ValueError("%s outside the repository: %s" % (what, relative))
    if not candidate.is_file():
        raise ValueError("%s is not a file: %s" % (what, relative))
    return candidate


def _window_rows(registry, what, required):
    """Return the validated "windows" rows of one registry file."""
    # Exact shapes only, as in replace_windows: a dict/list/str subclass can
    # spell the validated rows/ids/shards through accessors while the writer
    # reads different stored data. Plain shapes only.
    if type(registry) is not dict:
        raise ValueError("%s is not a registry object" % what)
    if "windows" not in registry:
        if required:
            raise ValueError("%s has no \"windows\" list" % what)
        rows = []
    else:
        rows = registry["windows"]
    if type(rows) is not list:
        raise ValueError("%s \"windows\" is not a list of records" % what)
    for row in rows:
        if type(row) is not dict or type(row.get("id")) is not str \
                or not row["id"]:
            raise ValueError(
                "%s window record has no string id: %r" % (what, row))
    return rows


def _load_registry_file(root, relative, what, windows_required,
                        allow_shards=False):
    """Load and validate one registry file; return (path, object, rows)."""
    path = _contained_file(root, relative, what)
    registry = _exact_json_read_check(json.loads(_exact_json_read_text(path.read_text(encoding="utf-8")), object_pairs_hook=_unique_object, parse_constant=_exact_json_read_constant, parse_float=_exact_json_read_float))
    if type(registry) is not dict:
        raise ValueError("%s is not a registry object" % what)
    # Registries written before the schema field existed stay writable;
    # a recorded schema other than the reader's 1 is drift, not a variant.
    if "schema_version" in registry and (
            type(registry["schema_version"]) is not int
            or registry["schema_version"] != 1):
        raise ValueError("unknown byte registry schema in %s" % what)
    if "data_windows" in registry \
            and type(registry["data_windows"]) is not list:
        raise ValueError(
            "%s \"data_windows\" is not a list of records" % what)
    if not allow_shards and registry.get("shards"):
        # Only the index lists shards (the reader refuses a
        # nested list): rewriting such a shard preserved the
        # nested list while the windows it names stayed outside
        # the replacement, leaving a registry load_registry
        # refuses and rows replace_windows never reached.
        raise ValueError(
            "%s lists nested shards: only the registry index may" % what)
    return path, registry, _window_rows(registry, what, windows_required)


def _shard_paths(index):
    if type(index) is not dict:
        raise ValueError("byte registry index is not a registry object")
    shards = index.get("shards", [])
    if type(shards) is not list or not all(
            type(shard) is str and shard for shard in shards):
        raise ValueError("byte registry \"shards\" is not a list of paths")
    if len(set(shards)) != len(shards):
        raise ValueError("duplicate shard in byte registry")
    return shards


def replace_windows(root, by_id, evidence_sha256=None, registry_rel=REGISTRY):
    # A replacement filed under one id but carrying another (or no id)
    # would silently rename the registry entry it lands on, so refuse
    # it before reading or writing anything.
    # Exact containers/text only: a dict subclass can spell the
    # validated mapping/entry through items()/get() while the
    # lookup and JSON writer below read different underlying
    # data (e.g. an entry whose get("id") answers the filed id
    # while its stored id renames the row), and a str subclass
    # can lie through __eq__/__hash__. Plain shapes only.
    if type(by_id) is not dict:
        raise ValueError("replacements must be a mapping by window id")
    for window_id, entry in by_id.items():
        if type(window_id) is not str or not window_id \
                or type(entry) is not dict \
                or type(entry.get("id")) is not str \
                or entry.get("id") != window_id:
            raise ValueError(
                "replacement for %r must be an entry with that id" % (window_id,)
            )
    if evidence_sha256 is not None and (
            type(evidence_sha256) is not dict
            or not all(type(path) is str and type(digest) is str
                       for path, digest in evidence_sha256.items())):
        raise ValueError("evidence_sha256 must map paths to digests")
    root = Path(root).resolve()
    index_path, index, index_rows = _load_registry_file(
        root, registry_rel, "byte registry index", windows_required=False,
        allow_shards=True)
    # Read and validate every shard and resolve every requested id before
    # writing anything: a malformed shard or a missing id must not leave
    # earlier shards rewritten while the index still describes the old
    # registry. Match against by_id, not pending: pending only tracks ids
    # not seen yet, so an id duplicated across shards (or in a shard and
    # the index) must still be replaced in every file that holds it, not
    # just the first one.
    pending = set(by_id)
    shards = []
    # Identity, not spelling: resolved paths catch respellings
    # and symlinks, but a hardlinked repeat of a shard is a
    # second name for the same inode -- the registry then lists
    # one shard twice, its windows materialize twice, and both
    # payloads land on the shared inode. Compare (device, inode).
    index_stat = index_path.stat()
    seen_identities = {(index_stat.st_dev, index_stat.st_ino)}
    for shard_rel in _shard_paths(index):
        path, shard, rows = _load_registry_file(
            root, shard_rel, "byte registry shard %s" % shard_rel,
            windows_required=True)
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if identity in seen_identities:
            raise ValueError(
                "byte registry shard resolves to another registry file: %s"
                % shard_rel)
        seen_identities.add(identity)
        hit = [row["id"] for row in rows if row["id"] in by_id]
        if hit:
            shard["windows"] = [by_id.get(row["id"], row) for row in rows]
            shards.append((path, shard))
            pending.difference_update(hit)
    hit = [row["id"] for row in index_rows if row["id"] in by_id]
    index["windows"] = [by_id.get(row["id"], row) for row in index_rows]
    pending.difference_update(hit)
    if pending:
        raise KeyError("windows not in registry: " + ", ".join(sorted(pending)))
    if evidence_sha256 is not None:
        index["evidence_sha256"] = evidence_sha256
    # Serialize every payload before writing any file: a replacement
    # value JSON cannot spell (a set, bytes, ...) or a non-finite float
    # (which json.dumps would otherwise write as the invalid JSON
    # tokens NaN/Infinity) must refuse the whole registry, not leave
    # earlier shards rewritten when a later payload fails to encode.
    payloads = [
        (path, json.dumps(shard, separators=(",", ":"), allow_nan=False) + "\n")
        for path, shard in shards
    ]
    payloads.append((
        index_path,
        json.dumps(index, separators=(",", ":"), ensure_ascii=False,
                   allow_nan=False) + "\n",
    ))
    for path, payload in payloads:
        path.write_text(payload, encoding="utf-8")
