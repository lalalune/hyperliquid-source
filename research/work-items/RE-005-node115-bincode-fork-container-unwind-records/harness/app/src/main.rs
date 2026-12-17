#![forbid(unsafe_code)]
use bincode_fork::{decode_vec_with, Configuration, Decode, DecodeError, DecoderImpl, SliceReader};
use std::collections::BTreeSet;
use std::hint::black_box;
use types_crate::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A second codegen unit that drops the same containers. `<Vec<T> as Drop>::drop` and the B-tree iterator then
/// have callers in two units, so they are hidden symbols rather than private ones and stay out of line.
pub mod other {
    use super::*;
    use std::collections::{BTreeMap, HashMap};
    macro_rules! bulk {
        ($($name:ident $k:ty, $v:ty;)*) => {$(
            #[inline(never)]
            pub fn $name(m: &mut BTreeMap<$k, $v>, h: &mut HashMap<$k, $v>, v: Vec<($k, $v)>) -> usize {
                for (k, x) in v {
                    if let Some(old) = m.insert(k, x) {
                        h.insert(k, old);
                    }
                }
                let mut s: Vec<_> = h.iter().map(|(k, v)| (*k, *v)).collect();
                s.sort();
                println!("{:?}", s);
                s.len() + m.len()
            }
        )*};
    }
    // Only makes the unit large enough that rustc does not merge it into another one.
    bulk! { f1 u8, u64; f2 u16, u64; f3 u32, u64; f4 u64, u64; f5 i64, u32; f6 i32, u16; }

    #[inline(never)]
    pub fn drops(a: Vec<Arcs16>, b: Vec<Arcs16Dir>, c: Vec<Row400>, d: BTreeSet<Addr>) {
        drop(a);
        println!("a");
        drop(b);
        println!("b");
        drop(c);
        for k in d {
            println!("{:?}", k);
        }
    }

    pub fn all() {
        black_box((f1 as *const (), f2 as *const (), f3 as *const ()));
        black_box((f4 as *const (), f5 as *const (), f6 as *const ()));
        black_box(drops as *const ());
    }
}

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

fn keep<T>() {
    black_box(
        decode_vec_with::<T, Dec>
            as fn(&mut Dec, fn(&mut Dec) -> Result<T, DecodeError>) -> Result<Vec<T>, DecodeError>,
    );
}

#[cfg(not(apart = "element"))]
fn fill_int() {
    macro_rules! ints {
        ($($n:literal)*) => {$(
            black_box(bincode_fork::int::words::<$n, Dec> as fn(&mut Dec) -> Result<[u64; $n], DecodeError>);
        )*};
    }
    ints! { 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 }
}

#[cfg(apart = "element")]
fn fill_elements() {
    macro_rules! elements {
        ($($n:literal)*) => {$(
            black_box(<Fill<$n> as Decode>::decode::<Dec> as fn(&mut Dec) -> Result<Fill<$n>, DecodeError>);
        )*};
    }
    elements! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 }
}

/// Size filler for the decoder unit, as in `other`.
fn fill() {
    macro_rules! words {
        ($($n:literal)*) => {$( keep::<[u64; $n]>(); )*};
    }
    words! { 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 }
}

fn main() {
    other::all();
    black_box(grow_host as *const ());
    black_box(drop_host as *const ());
    black_box(grow_plain as *const ());
    keep::<T24A8>(); keep::<T32A1>(); keep::<T32A8>(); keep::<T72A8>(); keep::<T96A8>(); keep::<T104A8>();
    keep::<Pair32>();
    keep::<Arcs16>();
    keep::<Row400>();
    fill();
    #[cfg(apart = "element")]
    fill_elements();
    #[cfg(not(apart = "element"))]
    fill_int();
    let mut dec = DecoderImpl {
        reader: SliceReader { slice: black_box(&[]) },
        config: Configuration { limit: black_box(None) },
        bytes_read: black_box(0),
    };
    // Two call sites each, so the decoders are not inlined here.
    let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));
    let _ = black_box(<Vec<Arcs16Dir> as Decode>::decode(&mut dec));
    black_box(bincode_fork::decode_pair::<T72A8Dir, Dec> as fn(&mut Dec) -> Result<(Vec<T72A8Dir>, Vec<T72A8Dir>), DecodeError>);
    // Address taken: the symbol keeps its full ABI, including the returned result pointer.
    black_box(<BTreeSet<Addr> as Decode>::decode::<Dec> as fn(&mut Dec) -> Result<BTreeSet<Addr>, DecodeError>);
    black_box(&dec);
}
