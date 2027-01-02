"""Choose, for every uncompared function, the compiled body whose references agree best, and say what is proven."""
import collections, glob, hashlib, pickle, re
import names as N
from match import same_file
import target as T

ALLOC = re.compile(r"_rjem_|malloc$|sdallocx$|_Unwind_Resume$|rust_alloc|rust_dealloc|rust_realloc|memcpy$|memmove$|memset$|memcmp$|bcmp$|rust_no_alloc")


def load(patterns):
    hits, votes, rows = collections.defaultdict(list), collections.defaultdict(collections.Counter), []
    for p in sorted(q for x in patterns for q in sorted(glob.glob(x))):
        try:
            d = pickle.load(open(p, "rb"))
        except (EOFError, pickle.UnpicklingError):
            continue
        rows.append(d["row"])
        for k, v in d["votes"].items():
            votes[N.plain(k)].update(v)
        for a, hs in d["hits"].items():
            for h in hs:
                hits[a].append(dict(h, harness=d["row"]["harness"], units=d["row"]["units"]))
    return hits, votes, rows


def same_function(name, text):
    """Does a registry label name this function? True, False, or None when the label names none."""
    plain = " ".join(N.plain(w) for w in text.split())
    last = N.key(name)
    if last and last[0] in re.findall(r"\w+", plain):
        return True
    if name[40:] and name[:60] in plain:  # results stored before 2026-12-17 21:30Z cut long names
        return True
    return False if re.search(r"_ZN\d|_RN|\w+(<.*>)?::\w+", text) and "twin of" not in text else None


def site(s, votes, label):
    """(verdict, text): '=' same thing, '~' same function but another instance or line, '?' not settled, '!' something else."""
    mark, what, va = s
    if what.startswith("extern "):
        name = N.plain(what[7:].rsplit(" @", 1)[0])
        if name.startswith("anon."):
            return "?", "unnamed data"
        if va in votes.get(name, ()):
            return "=", "call " + name
        same = same_function(name, label[va]) if va in label else None
        if same is False and votes.get(name):
            return "!", "call %s, node calls %s" % (name, label[va][:80])
        return ("=" if same else "?"), "call " + name
    if what.startswith("call "):
        cut = len(what[5:].split(": ")[0]) == 90  # older results stored only 90 characters of the name
        name = N.plain(what[5:].split(": ")[0])
        if mark == "=":
            return "=", "call " + name
        if va not in label:
            return "?", "call " + name
        same = same_function(name, label[va])
        if same is not False or cut:
            return ("~" if same else "?"), "call " + name
        if N.crate(what[5:].split(": ")[0]) not in KNOWN:
            return "?", "call of a harness function"
        return "!", "call %s, node calls %s" % (name, label[va][:80])
    if what.startswith("table"):
        return ("=" if mark == "=" else "?"), "table"
    if what.startswith("data") and mark == "!":
        t = T.at(va, 48) or b""
        short = re.fullmatch(r"data ([0-9a-f]{16})0{8}", what)
        if short and t[:8] == bytes.fromhex(short[1]):  # an eight-byte constant in a section padded to sixteen
            return "?", "constant %s, the node's copy is not padded" % short[1]
        shown = "".join(chr(c) if 32 <= c < 127 else "." for c in t)
        return "!", "%s, node has %r" % (what, shown)
    if mark == "!" and what.startswith("location ") and " vs /" in what:  # stored before vendored copies counted as the same file
        what = re.sub(r"\bwt-[\w-]+/", "", what)
        mine, got = (x.rsplit(":", 2) for x in what[9:].split(" vs "))
        return ("~" if same_file(mine[0], got[0]) else "!"), what
    if what == "writable" and va:  # results stored before 22:00Z did not compare constants that need relocation
        place = T.location(va)
        if place:
            return "?", "node location %s:%d:%d" % place
        if T.texts(va):
            return "?", "node text " + T.texts(va)[0]
    return mark, re.sub(r"\bwt-[\w-]+/", "", what)


KNOWN = set(N.STD) | set("""serde serde_core serde_json rmp rmp_serde hashbrown indexmap tokio hyper h2 http bytes futures_util futures_channel
futures_core alloy_primitives alloy_consensus alloy_eips alloy_rlp alloy_trie alloy_serde ruint revm rayon rayon_core crossbeam_epoch crossbeam_deque
crossbeam_channel crossbeam_utils primitive_types fixed_hash impl_serde uint smallvec arrayvec itoa ryu memchr regex regex_automata regex_syntax aho_corasick
chrono tracing tracing_core tracing_subscriber parking_lot parking_lot_core lock_api once_cell clap url idna percent_encoding hex base64 num_bigint num_traits
num_integer rust_decimal sha2 sha3 digest k256 ecdsa elliptic_curve ed25519_dalek curve25519_dalek rand rand_core rand_chacha anyhow thiserror either itertools
jsonrpsee_core jsonrpsee_types jsonrpsee_server tower slab mio socket2 want httparse dashmap lru nybbles derive_more simd_json bincode lz4_flex zstd
serde_with serde_yaml rustls ring webpki tungstenite tokio_tungstenite tokio_util tokio_rustls hyper_util sysinfo foldhash ahash fxhash siphasher
equivalent auto_impl async_trait pin_project pin_project_lite log time semver fastrand sharded_slab thread_local ansi_term unsafe_libyaml rocksdb csv csv_core
flate2 adler2 miniz_oxide crc32fast byteorder""".split())


def choose(a, cands, votes, label):
    best = None
    for h in cands:
        sites = [site(s, votes, label) for s in h["sites"]]
        n = collections.Counter(s[0] for s in sites)
        real = sum(s[0] == "=" and not ALLOC.search(s[1]) for s in sites)
        sym = h["names"][0]
        k = (n["!"], -real, n["~"] + n["?"], N.crate(sym) not in KNOWN, -h["literal"], sym)
        if best is None or k < best[0]:
            best = (k, h, sites, n, real)
    return best
