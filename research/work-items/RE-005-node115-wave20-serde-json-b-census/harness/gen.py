#!/usr/bin/env python3
"""Generate the RE-005 Wave-20 serde_json-b harness library (independently authored, MIT).

Neutral stand-in types only.  Every value type is an opaque newtype whose
Serialize/Deserialize is out of line, so that crates.io `serde_json 1.0.154`
generic code (`Compound` struct/map entries, struct-variant fields,
`MapAccess`/`SeqAccess` seeds) is instantiated with a non-inlined callee.  The
field names are synthetic strings whose only property that reaches machine code
is their *length* (an immediate); their bytes live in .rodata behind a
relocation.  No Hyperliquid field name, type or byte is reproduced.

Usage: python3 gen.py      (rewrites bin_sjb/src/gen.rs)
"""
import pathlib

HERE = pathlib.Path(__file__).resolve().parent

# name: (tuple-struct fields, serialize body, deserialize body)
LAYOUTS = {
    'N3': ('pub u64, pub u64, pub u64', 's.serialize_u64(self.0 ^ self.1 ^ self.2)',
           'let v = u64::deserialize(d)?; Ok(Self(v, v, v))'),
    'SX': ('pub String, pub u64', 's.serialize_str(&self.0)',
           'let v = String::deserialize(d)?; Ok(Self(v, 7))'),
    'OS': ('pub Option<String>, pub u64', 's.serialize_u64(self.1)',
           'let v = Option::<String>::deserialize(d)?; Ok(Self(v, 9))'),
    'VB': ('pub Vec<u64>, pub bool', 's.serialize_bool(self.1)',
           'let v = Vec::<u64>::deserialize(d)?; Ok(Self(v, true))'),
}
LAYOUT_ORDER = ['N3', 'SX', 'OS', 'VB']
# Deserialize-only value layouts for the MapAccess seed census: each gives
# `Result<Self, serde_json::Error>` a different discriminant/niche encoding.
# name: (tuple-struct fields, constructor from `v: u64`)
DLAYOUTS = {
    'N3': ('u64, u64, u64', '(v, v, v)'),
    'SX': ('String, u64', '(String::new(), v)'),
    'OS': ('Option<String>, u64', '(None, v)'),
    'VB': ('Vec<u64>, bool', '(Vec::new(), v == 1)'),
    'ON': ('Option<u64>, u64, u64', '(Some(v), v, v)'),
    'BL': ('u64, bool, u64', '(v, v == 2, v)'),
    'B2': ('u64, u64, bool', '(v, v, v == 3)'),
    'B3': ('bool, u64, u64', '(v == 4, v, v)'),
    'NZ': ('u64, core::num::NonZeroU32, u64', '(v, core::num::NonZeroU32::MIN, v)'),
    'NZ2': ('core::num::NonZeroU32, u32, u64, u64', '(core::num::NonZeroU32::MIN, v as u32, v, v)'),
    'NZ3': ('u64, u64, core::num::NonZeroU32, u32', '(v, v, core::num::NonZeroU32::MIN, v as u32)'),
    'CH': ('char, u64, u64', "('a', v, v)"),
    'BU': ('u64, bool, u8, u64', '(v, v == 5, v as u8, v)'),
    'OB': ('Option<bool>, u64, u64', '(None, v, v)'),
    'OO': ('Option<Option<String>>, u64', '(None, v)'),
    'BX': ('Box<u64>, u64, u64', '(Box::new(v), v, v)'),
    'U3': ('u32, u32, u64, u64', '(v as u32, v as u32, v, v)'),
    'NB': ('u64, u64, u64, bool, bool', '(v, v, v, v == 1, v == 2)'),
    # repr(C) stand-ins pin the niche offset explicitly ('C' prefix).
    'CB08': ('u64, bool, u64, u64', '(v, v == 1, v, v)'),
    'CB18': ('u64, u64, u64, bool', '(v, v, v, v == 1)'),
    'CB1C': ('u64, u64, u64, u32, bool', '(v, v, v, v as u32, v == 1)'),
    'CB22': ('u64, u64, u64, u64, u16, bool', '(v, v, v, v, v as u16, v == 1)'),
    'CQ08': ('u64, Option<bool>, u64, u64', '(v, None, v, v)'),
    'CN08': ('u64, core::num::NonZeroU32, u32, u64', '(v, core::num::NonZeroU32::MIN, v as u32, v)'),
    'CN24': ('u64, u64, u64, u64, u32, core::num::NonZeroU32', '(v, v, v, v, v as u32, core::num::NonZeroU32::MIN)'),
    'CD20': ('u32, u32, u32, u32, u32', '(v as u32, v as u32, v as u32, v as u32, v as u32)'),
    'OD20': ('Option<[u32; 5]>, u32', '(None, v as u32)'),
}
KEY_LENS = list(range(1, 41))
KINDS = {'T': '{}', 'V': 'Vec<{}>', 'O': 'Option<{}>', 'M': 'BTreeMap<String, {}>', 'B': 'Box<{}>',
         'W': 'Vec<{}>', 'S': 'BTreeSet<{}>', 'Z': 'BTreeSet<{}>'}
# (fields per struct, field kinds)
VCOPIES = [(4, 'TT'), (3, 'TW'), (6, 'TB'), (5, 'TS'), (2, 'T'), (4, 'ZT')]
VMAP_TYPES = 3
PRIMS = ['u64', 'i64', 'u32', 'i32', 'u16', 'u8', 'bool', 'f64', 'f32', 'String', 'Option<u64>',
         'Option<String>', 'Option<bool>', 'char', 'usize', 'u128', 'i128', 'Vec<u64>', 'Vec<String>',
         'Option<i64>', 'Option<f64>', 'Vec<u8>', '(u64, u64)', 'i8', 'i16', 'u16', 'Option<u32>',
         'BTreeSet<String>', 'BTreeSet<u64>', 'BTreeMap<String, u64>', 'BTreeMap<u64, String>',
         'Vec<(u64, u64)>', 'BTreeSet<(u64, String)>', 'Option<u8>', 'Box<str>', 'Option<char>']
PRIM_USERS = 4
ELEM_WORDS = [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16]
ELEM_KINDS = ['Vec<{}>', 'Option<{}>', 'BTreeMap<String, {}>', 'Box<{}>']
COPIES = [(8, 'TVOM'), (3, 'TV'), (13, 'TV'), (5, 'TBW'), (21, 'TW'), (2, 'TB'), (6, 'SM'), (11, 'TS'), (4, 'ZW'), (9, 'TZ')]


def split_fields(fields):
    out, depth, cur = [], 0, ''
    for ch in fields:
        if ch == '<':
            depth += 1
        elif ch == '>':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur)
            cur = ''
        else:
            cur += ch
    out.append(cur)
    return out


def expand(init):
    n = len(split_fields(init.strip()[1:-1].replace('(', '<').replace(')', '>')))
    return '(' + ', '.join(f't.{i}' for i in range(n)) + ')'


class Gen:
    def __init__(self):
        self.out = []
        self.ntype = 0
        self.nkey = 0
        self.roots = []  # (module, type) to exercise

    def w(self, line=''):
        self.out.append(line)

    def key(self, n):
        """A synthetic, unique snake_case identifier of exactly n bytes."""
        self.nkey += 1
        letters = 'abcdefghijklmnopqrstuvwxyz'
        seed = self.nkey
        s = ''
        while len(s) < n:
            s += letters[(seed * 7 + len(s) * 3) % 26]
        return s

    def new_type(self, layout, ind='    '):
        self.ntype += 1
        name = f'T{self.ntype:03d}{layout}'
        fields, ser, de = LAYOUTS[layout]
        w = self.w
        w(f'{ind}#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]')
        w(f'{ind}pub struct {name}({fields});')
        w(f'{ind}impl Serialize for {name} {{')
        w(f'{ind}    #[inline(never)]')
        # A data-dependent error path keeps the callee visibly fallible
        # (otherwise IPSCCP proves `Ok(())` and callers drop the check).
        w(f'{ind}    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {{')
        w(f'{ind}        if core::hint::black_box(self.1 as u64) == 0x5a5a {{ return Err(serde::ser::Error::custom("{name}")); }}')
        w(f'{ind}        {ser}')
        w(f'{ind}    }}')
        w(f'{ind}}}')
        w(f"{ind}impl<'de> Deserialize<'de> for {name} {{")
        w(f'{ind}    #[inline(never)]')
        w(f"{ind}    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {{ {de} }}")
        w(f'{ind}}}')
        return name

    def new_dtype(self, layout, ind='    '):
        self.ntype += 1
        name = f'D{self.ntype:03d}{layout}'
        fields, init = DLAYOUTS[layout]
        w = self.w
        if layout.startswith('C'):
            w(f'{ind}#[repr(C)]')
        w(f'{ind}pub struct {name}({", ".join("pub " + f.strip() for f in split_fields(fields))});')
        w(f'{ind}impl Default for {name} {{ fn default() -> Self {{ let v = 0u64; let t = {init}; Self{expand(init)} }} }}')
        w(f"{ind}impl<'de> Deserialize<'de> for {name} {{")
        w(f'{ind}    #[inline(never)]')
        w(f"{ind}    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {{")
        w(f'{ind}        let v = u64::deserialize(d)?; let t = {init}; Ok(Self{expand(init)})')
        w(f'{ind}    }}')
        w(f'{ind}}}')
        return name

    def new_derived(self, ind='    '):
        """A small derived struct whose Serialize inlines into its container's loop."""
        self.ntype += 1
        name = f'W{self.ntype:03d}'
        self.w(f'{ind}#[derive(Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord)]')
        self.w(f'{ind}pub struct {name} {{ pub {self.key(2)}: u64, pub {self.key(5)}: String, '
               f'pub {self.key(3)}: u64, pub {self.key(4)}: bool }}')
        return name

    def module(self, name, body):
        self.w(f'pub mod {name} {{')
        self.w('    use super::*;')
        body()
        self.w('}')

    def run(self):
        w = self.w
        w('#![allow(dead_code, non_camel_case_types, non_snake_case)]')
        w('//! GENERATED by gen.py -- RE-005 Wave-20 serde_json-b harness (MIT).')
        w('use serde::{Deserialize, Deserializer, Serialize, Serializer};')
        w('use std::collections::{BTreeMap, BTreeSet};')
        w('')
        # 1. Structs whose every field has its own value type (const-key fields).
        #    Each copy uses a different struct width so that the inliner sees
        #    differently sized callers; field kinds wrap the value type.
        gi = 0
        for per, kinds in COPIES:
            slots = [(L, lay, kind) for L in KEY_LENS for kind in kinds for lay in LAYOUT_ORDER[:1 if kind != 'T' else 4]]
            # Deterministic interleave so every key length lands at many field positions.
            stride = 7 if len(slots) % 7 else 11
            slots = [slots[(i * stride) % len(slots)] for i in range(len(slots))]
            groups = [slots[i:i + per] for i in range(0, len(slots), per)]
            for g in groups:
                mod = f'u{gi:03d}'
                def body(g=g, gi=gi):
                    fields = [(self.key(L), KINDS[kind].format(self.new_derived() if kind in 'WZ' else self.new_type(lay)))
                              for L, lay, kind in g]
                    w('    #[derive(Serialize, Deserialize, Default)]')
                    w(f'    pub struct U{gi:03d} {{')
                    for k, t in fields:
                        w(f'        pub {k}: {t},')
                    w('    }')
                    # Second (nested) user of every container type, so the
                    # container's collect_seq/collect_map has two call sites.
                    w('    #[derive(Serialize, Deserialize, Default)]')
                    w(f'    pub struct H{gi:03d} {{')
                    for k, t in fields:
                        if not t.startswith('T'):
                            w(f'        pub {self.key(len(k) % 7 + 2)}: Option<{t}>,')
                    w('    }')
                self.module(mod, body)
                self.roots.append(f'{mod}::U{gi:03d}')
                self.roots.append(f'{mod}::H{gi:03d}')
                gi += 1
        # 2. Struct variants whose every field has its own value type.
        ei = 0
        for per, kinds in VCOPIES:
            vslots = [(L, LAYOUT_ORDER[(L + j) % 4], kind) for L in KEY_LENS for j, kind in enumerate(kinds)]
            stride = 7 if len(vslots) % 7 else 11
            vslots = [vslots[(i * stride) % len(vslots)] for i in range(len(vslots))]
            vgroups = [vslots[i:i + per] for i in range(0, len(vslots), per)]
            for g in vgroups:
                mod = f'e{ei:03d}'
                def body(g=g, ei=ei):
                    fields = [(self.key(L), KINDS[kind].format(self.new_derived() if kind in 'WZ' else self.new_type(lay)))
                              for L, lay, kind in g]
                    w('    #[derive(Serialize, Deserialize)]')
                    w(f'    pub enum E{ei:03d} {{')
                    w('        Alpha { ' + ', '.join(f'{k}: {t}' for k, t in fields) + ' },')
                    w('        Beta(u64),')
                    w('    }')
                    w(f'    impl Default for E{ei:03d} {{ fn default() -> Self {{ E{ei:03d}::Beta(0) }} }}')
                self.module(mod, body)
                self.roots.append(f'{mod}::E{ei:03d}')
                ei += 1
        # 3. Shared value types: one type under several keys and containers.
        for pi, lay in enumerate(LAYOUT_ORDER * 2):
            mod = f'p{pi:02d}'
            def body(pi=pi, lay=lay):
                t = self.new_type(lay)
                w('    #[derive(Serialize, Deserialize, Default)]')
                w(f'    pub struct P{pi:02d} {{')
                w(f'        pub {self.key(5)}: {t},')
                w(f'        pub {self.key(9)}: {t},')
                w(f'        pub {self.key(3)}: Option<{t}>,')
                w(f'        pub {self.key(4)}: Vec<{t}>,')
                w(f'        pub {self.key(6)}: BTreeMap<String, {t}>,')
                w(f'        pub {self.key(2)}: u64,')
                w(f'        pub {self.key(8)}: Box<{t}>,')
                w(f'        pub {self.key(10)}: Box<{t}>,')
                w('    }')
                w('    #[derive(Serialize, Deserialize, Default)]')
                w(f'    pub struct Q{pi:02d} {{')
                w(f'        pub {self.key(7)}: {t},')
                w(f'        pub {self.key(11)}: Vec<{t}>,')
                w('    }')
            self.module(mod, body)
            self.roots.append(f'{mod}::P{pi:02d}')
            self.roots.append(f'{mod}::Q{pi:02d}')
        # 5. A neutral generic "pairs" map: its visitor (own module, not
        #    #[inline]) pulls keys/values through MapAccess::next_key/next_value,
        #    so serde_json's MapAccess seeds are instantiated per value type
        #    outside the derive-generated struct visitors.
        def body():
            w('    pub struct VMap<K, V>(pub Vec<(K, V)>);')
            w('    impl<K, V> Default for VMap<K, V> { fn default() -> Self { VMap(Vec::new()) } }')
            w('    struct VMapVisitor<K, V>(core::marker::PhantomData<(K, V)>);')
            w("    impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> serde::de::Visitor<'de> for VMapVisitor<K, V> {")
            w('        type Value = VMap<K, V>;')
            w("        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(\"a map\") }")
            w("        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {")
            w('            let mut out = Vec::new();')
            w('            while let Some(k) = map.next_key::<K>()? {')
            w('                let v = map.next_value::<V>()?;')
            w('                out.push((k, v));')
            w('            }')
            w('            Ok(VMap(out))')
            w('        }')
            w('    }')
            w("    impl<'de, K: Deserialize<'de>, V: Deserialize<'de>> Deserialize<'de> for VMap<K, V> {")
            w("        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {")
            w('            d.deserialize_any(VMapVisitor(core::marker::PhantomData))')
            w('        }')
            w('    }')
            w('    impl<K: Serialize, V: Serialize> Serialize for VMap<K, V> {')
            w('        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {')
            w('            s.collect_map(self.0.iter().map(|(k, v)| (k, v)))')
            w('        }')
            w('    }')
            for i in range(VMAP_TYPES):
                for lay in DLAYOUTS:
                    t = self.new_dtype(lay)
                    w('    #[derive(Deserialize, Default)]')
                    w(f'    pub struct M{t} {{ pub {self.key(4)}: VMap<String, {t}>, pub {self.key(6)}: VMap<u64, {t}> }}')
                    self.roots.append(f'vm::M{t}')
        self.module('vm', body)
        # 6. Plain std/primitive values under several keys: the key stays a
        #    parameter of SerializeMap::serialize_entry while the value's
        #    serializer (itoa/ryu/escaped string/...) inlines into it.
        def body():
            # Opaque element types of 8*n bytes: element stride is an
            # immediate in the inlined Vec/slice loops.
            for n in ELEM_WORDS:
                w('    #[derive(Default)]')
                w(f'    pub struct S{n:02d}(pub [u64; {n}]);')
                w(f'    impl Serialize for S{n:02d} {{')
                w('        #[inline(never)]')
                w('        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {')
                w(f'            if core::hint::black_box(self.0[0]) == 0x5a5a {{ return Err(serde::ser::Error::custom("S{n:02d}")); }}')
                w('            s.serialize_u64(self.0[1])')
                w('        }')
                w('    }')
            prims = PRIMS + [f'{k.format(f"S{n:02d}")}' for n in ELEM_WORDS for k in ELEM_KINDS]
            for i, prim in enumerate(prims):
                for j in range(PRIM_USERS):
                    w('    #[derive(Serialize, Deserialize, Default)]' if i < len(PRIMS) else '    #[derive(Serialize, Default)]')
                    w(f'    pub struct R{i:02d}x{j} {{ pub {self.key(5 + j)}: {prim}, pub {self.key(9 + j)}: {prim}, '
                      f'pub {self.key(2 + j)}: u64 }}')
                    self.roots.append(f'pr::R{i:02d}x{j}')
        self.module('pr', body)
        # 4. Display-backed value: Serializer::collect_str gives
        #    format_escaped_str_contents a second caller per formatter.
        def body():
            w('    #[derive(Default)]')
            w('    pub struct DispU(pub u64);')
            w('    impl Serialize for DispU {')
            w('        #[inline(never)]')
            w('        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }')
            w('    }')
            w('    #[derive(Serialize, Default)]')
            w('    pub struct CS { pub disp: DispU, pub other: DispU, pub ch: char }')
        self.module('cs', body)
        w('')
        w('#[inline(never)]')
        w('fn ser_all<T: Serialize>(v: &T) {')
        w('    let _ = core::hint::black_box(serde_json::to_vec(v));')
        w('    let _ = core::hint::black_box(serde_json::to_vec_pretty(v));')
        w('}')
        w('#[inline(never)]')
        w("fn de_all<T: for<'de> Deserialize<'de>>(buf: &[u8]) {")
        w('    let _ = core::hint::black_box(serde_json::from_slice::<T>(buf));')
        w('}')
        w('pub fn exercise_all(buf: &[u8]) {')
        w('    ser_all(&core::hint::black_box(cs::CS::default()));')
        for r in self.roots:
            if r.startswith('vm::') or (r.startswith('pr::R') and int(r[5:7]) >= len(PRIMS)):
                if r.startswith('pr::'):
                    w(f'    ser_all(&core::hint::black_box({r}::default()));')
                    continue
                w(f'    de_all::<{r}>(buf);')
                continue
            w(f'    ser_all(&core::hint::black_box({r}::default()));')
            w(f'    de_all::<{r}>(buf);')
        w('}')
        (HERE / 'bin_sjb/src/gen.rs').write_text('\n'.join(self.out) + '\n')


if __name__ == '__main__':
    Gen().run()
