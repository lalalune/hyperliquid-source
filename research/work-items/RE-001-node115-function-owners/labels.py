"""Read an owner out of a registered window's label, when the label really names one.

Returned owners: `crate:<name>` for a dependency, `sysroot:<name>` for the Rust sysroot, `native:<name>` for
C, C++ or assembly, `component:<id>` for a first-party component, or None.
"""
import re

SYSROOT = {'core', 'alloc', 'std', 'compiler_builtins', 'proc_macro', 'gimli', 'addr2line', 'rustc_demangle', 'miniz_oxide',
           'panic_unwind', 'unwind', 'std_detect'}
# Crates that other workers wrote to stand in for first-party code. Their names say nothing about the owner.
STAND_IN = re.compile(r'^(hl_|hl[0-9]|alt_|node115|node_|foundation|abci|action|trading_action|w\d|probe|base$|l1$|serialization|twin|gen_|shim|fp_|'
                      r'ing_action|layout|bodies|matched|repro|recon|stub|harness|lib$|main$|src$|db$|node$|net_utils$|evm_rpc$|info|vote|consensus|risk|fees|'
                      r'orderbook|staking|bridge|dex|exchange|storage|transport|vault|assets|l1_|constants|evm_|rpc_|json_|rmp_wire|unb|drop|types|test)')
ALIASES = {'rmp_serde_fork': 'rmp_serde', 'http_body_util': 'http_body_util'}
WORDS = [('rayon', 'rayon_core'), ('tokio', 'tokio'), ('anyhow', 'anyhow'), ('serde_json', 'serde_json'), ('rmp-serde', 'rmp_serde'), ('rmp_serde', 'rmp_serde'),
         ('h2 ', 'h2'), ('hyper ', 'hyper'), ('chrono', 'chrono'), ('rayon', 'rayon'), ('alloy-sol-types', 'alloy_sol_types'),
         ('http_body', 'http_body'), ('ethers-core', 'ethers_core'), ('bincode-fork', 'bincode'), ('bincode fork', 'bincode'), ('hashbrown', 'hashbrown'),
         ('indexmap', 'indexmap'), ('log4rs', 'log4rs'), ('serde ', 'serde_core'), ('bytes ', 'bytes'), ('crossbeam', 'crossbeam'),
         ('reqwest', 'reqwest'), ('clap', 'clap'), ('axum', 'axum'), ('tower', 'tower'), ('revm', 'revm'), ('secp256k1', 'secp256k1')]
ESCAPES = [('$LT$', '<'), ('$GT$', '>'), ('$RF$', '&'), ('$BP$', '*'), ('$C$', ','), ('$LP$', '('), ('$RP$', ')'), ('$u20$', ' '),
           ('$u7b$', '{'), ('$u7d$', '}'), ('$u5b$', '['), ('$u5d$', ']'), ('$u27$', "'"), ('$u3b$', ';'), ('$u2b$', '+'), ('$u22$', '"'), ('..', '::')]
WRAP = re.compile(r"^(?:&mut |&|\*const |\*mut |dyn |mut |'\w+ |\(|\[)+")


def legacy_path(symbol):
    """The path segments of a `_ZN...E` symbol, unescaped. Truncated symbols give the segments that are complete."""
    i, out = symbol.find('ZN') + 2, []
    while i < len(symbol) and symbol[i].isdigit():
        m = re.compile(r'\d+').match(symbol, i)
        n, i = int(m[0]), m.end()
        s = symbol[i:i + n]
        i += n
        for a, b in ESCAPES:
            s = s.replace(a, b)
        out.append(s[1:] if s.startswith('_<') else s)
    return out


def split_as(text):
    """Split the inside of a leading `<A as B>` into A and B at nesting depth zero."""
    depth = start = 0
    for i, c in enumerate(text):
        if c == '<':
            depth += 1
            if depth == 1:
                start = i + 1
        elif c == '>' and (i == 0 or text[i - 1] != '-'):
            depth -= 1
            if depth == 0:
                return text[start:i], None, text[i + 1:]
        elif depth == 1 and text.startswith(' as ', i):
            a, level = text[start:i], 1
            for j in range(i + 4, len(text)):
                level += (text[j] == '<') - (text[j] == '>' and text[j - 1] != '-')
                if level == 0:
                    return a, text[i + 4:j], text[j + 1:]
            return a, text[i + 4:], ''
    return text[start:], None, ''


def defining_crate(self_crate, trait_crate, wrapped=False, shim=False):
    """The crate that holds the impl `<A as B>`, given the crates of A and of B.

    A dependency holds the impls of its own types. When both crates are sysroot crates, the impl sits in the later one (core < alloc <
    the crates std links < std): the earlier crate cannot name an item of the later one, so core has no impl on `Vec`.
    A reference, tuple or slice of a sysroot type keeps the trait's crate, because demangled v0 names print core's blanket `impl Debug for &T` as
    `<&std::process::ExitStatus as core::fmt::Debug>`. So does the `FnOnce` vtable shim that the compiler makes for a closure.
    """
    if self_crate and self_crate not in SYSROOT:
        return self_crate
    if not self_crate or not trait_crate or trait_crate not in SYSROOT or wrapped or shim:
        return trait_crate or self_crate
    return max(trait_crate, self_crate, key=layer)


def layer(crate):
    return {'core': 0, 'alloc': 1, 'std': 3}.get(crate, 2)


def crate_of(path):
    """The crate that defines a demangled Rust path, or None."""
    path = path.strip()
    if 'drop_in_place' in path.split('<')[0]:
        return 'core'
    if path.startswith('<'):
        a, b, rest = split_as(path)
        inner = WRAP.sub('', a)
        return defining_crate(crate_of(inner), crate_of(b) if b else None, inner != a, '{shim:' in rest)
    path = WRAP.sub('', path)
    if path.startswith('<'):
        return crate_of(path)
    m = re.match(r'([A-Za-z_]\w*)(?:\[[0-9a-f]+\])?::', path)
    return m[1] if m else None


class V0:
    """Just enough of the v0 mangling grammar to find the crate that defines the item a symbol names."""

    def __init__(self, symbol):
        self.s, self.i = symbol[2:], 0

    def defining(self):
        """The crate of the first path root, except for a provided trait method (`Y`), which the trait's crate defines."""
        seen = len(self.s) + 1
        try:
            while True:
                tag = self.take()
                if tag == 'C':
                    return self.ident()
                if tag == 'N':
                    self.take()
                elif tag in 'MX':
                    self.disambiguator()
                elif tag == 'Y':
                    self.type()
                elif tag == 'B':
                    if self.i >= seen:  # each back reference sits before the last one, so a loop is malformed
                        return None
                    seen = self.i
                    self.i = self.base62()
                elif tag != 'I':
                    return None
        except (IndexError, ValueError, RecursionError):  # truncated in the label
            return None

    def take(self):
        self.i += 1
        return self.s[self.i - 1]

    def eat(self, c):
        hit = self.s[self.i] == c
        self.i += hit
        return hit

    def base62(self):
        end = self.s.index('_', self.i)
        digits, self.i = self.s[self.i:end], end + 1
        n = 0
        for c in digits:
            n = n * 62 + '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'.index(c)
        return n + 1 if digits else 0

    def disambiguator(self):
        if self.eat('s'):
            self.base62()

    def ident(self):
        self.disambiguator()
        self.eat('u')
        m = re.compile(r'(0|[1-9]\d*)_?').match(self.s, self.i)
        if not m:
            raise ValueError
        self.i = m.end() + int(m[1])
        if self.i > len(self.s):
            raise ValueError
        return self.s[m.end():self.i]

    def path(self):
        tag = self.take()
        if tag == 'C':
            self.ident()
        elif tag == 'N':
            self.take()
            self.path()
            self.ident()
        elif tag in 'MX':
            self.disambiguator()
            self.path()
            self.type()
            if tag == 'X':
                self.path()
        elif tag == 'Y':
            self.type()
            self.path()
        elif tag == 'I':
            self.path()
            while not self.eat('E'):
                if self.eat('L'):
                    self.base62()
                elif self.eat('K'):
                    self.const()
                else:
                    self.type()
        elif tag == 'B':
            self.base62()
        else:
            raise ValueError

    def type(self):
        tag = self.take()
        if tag.islower():
            return
        if tag in 'RQ':
            if self.eat('L'):
                self.base62()
            self.type()
        elif tag in 'PSO':
            self.type()
        elif tag == 'A':
            self.type()
            self.const()
        elif tag == 'T':
            while not self.eat('E'):
                self.type()
        elif tag == 'F':
            if self.eat('G'):
                self.base62()
            self.eat('U')
            if self.eat('K') and not self.eat('C'):
                self.ident()
            while not self.eat('E'):
                self.type()
            self.type()
        elif tag == 'D':
            if self.eat('G'):
                self.base62()
            while not self.eat('E'):
                self.path()
                while self.eat('p'):
                    self.ident()
                    self.type()
            if not self.eat('L'):
                raise ValueError
            self.base62()
        elif tag == 'B':
            self.base62()
        else:
            self.i -= 1
            self.path()

    def const(self):
        if self.eat('p'):
            return
        if self.eat('B'):
            self.base62()
            return
        if not self.take().islower():  # structural constants do not occur in a trait path here
            raise ValueError
        self.eat('n')
        self.i = self.s.index('_', self.i) + 1


def symbol_crate(label):
    """(crate, path) for the symbol or Rust path inside a label."""
    m = re.search(r'_ZNK?S?\w*|_ZN[\w$.]+', label)
    m = re.search(r'_?ZN(?=\d)[\w$.]+', label)
    if m:
        parts = legacy_path(m[0])
        if parts:
            joined = '::'.join(parts)
            return crate_of(joined), joined
    m = re.search(r'_R[A-Z]\w+', label)
    if m:
        roots = re.findall(r'C(?:s[0-9A-Za-z]+_)?(\d+)_?([A-Za-z_]\w*)', m[0])
        if 'drop_in_place' in m[0]:
            return 'core', m[0]
        crate = V0(m[0]).defining()
        if crate:
            return crate, m[0]
        for n, rest in roots:
            return rest[:int(n)], m[0]
    m = re.search(r'(?:^|[\s(:])((?:&mut |&)?<+[^\n]*|[a-z_]\w*(?:::[\w<>{}#, ]+)+)', label)
    if m and '::' in m[1]:
        return crate_of(m[1]), m[1]
    return None, None


# First words of relative paths in labels (`vec::IntoIter`, `mpsc::list`): modules and functions, not crates.
MODULES = set('''slice span shared io next shrink_to vec btree_map serialize_entry varint_decode_i64 varint_encode_u32 ser de vec_deque random consume_iter lemire
grapheme_extend dispatchers encoder mpsc str invalid_params map set node sync task time fmt ptr mem iter list raw entry table lock value'''.split())


def owner_of(crate):
    crate = ALIASES.get(crate, crate)
    if crate in SYSROOT:
        return 'sysroot:' + crate
    return None if STAND_IN.match(crate) or crate in MODULES or crate.startswith('_') else 'crate:' + crate.replace('-', '_')


def dependency_owner(window):
    """(owner, basis) for a window the registry tags as a dependency."""
    dep, label = window['dependency'], window['label']
    if dep == 'native-libraries':
        m = re.match(r'([A-Za-z][\w.-]*?)(?:-sys)?[ :(]', label)
        for key in ('rocksdb', 'jemalloc', 'secp256k1', 'zstd', 'blst', 'keccak', 'openssl', 'sha2', 'blake3', 'lz4', 'snappy', 'bzip2', 'zlib', 'libgcc', 'libunwind', 'c-kzg', 'ring', 'libstdc++', 'glibc'):
            if key in label.lower():
                return 'native:' + key, 'label'
        return 'native:' + (m[1].lower() if m else 'unnamed'), 'label'
    if dep in ('compiler-builtins', 'compiler_builtins'):
        return 'sysroot:compiler_builtins', 'label'
    crate, path = symbol_crate(label)
    owner = owner_of(crate) if crate else None
    if owner:
        return owner, 'symbol'
    if dep in ('rust-core', 'rust-alloc', 'rust-std'):
        return 'sysroot:' + dep[5:], 'registry'
    low = label.lower()
    if crate is None or crate in MODULES:
        for word, name in WORDS:
            if word in low:
                return 'crate:' + name, 'label'
    m = re.match(r'([a-z][a-z0-9_-]+) \(?\d+\.\d+\.\d+', label)
    if m and (crate is None or crate in MODULES):
        return 'crate:' + m[1].replace('-', '_'), 'label'
    return None, 'stand-in type' if crate else 'no name'
