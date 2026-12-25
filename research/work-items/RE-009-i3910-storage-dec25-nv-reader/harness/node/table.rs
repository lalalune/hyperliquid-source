//! Filler. It gives alloc's vec and raw_vec modules codegen units away from the reader, as in the node.
macro_rules! each { ($f:ident $($n:literal)*) => { std::hint::black_box([$($f::<$n> as *const ()),*]) } }
#[inline(never)]
pub fn put<const N: usize>(rows: &mut Vec<[u32; N]>, row: [u32; N]) { rows.push(row); }
#[inline(never)]
pub fn edit<const N: usize>(rows: &mut Vec<[u32; N]>, row: [u32; N], at: usize) {
    rows.extend((0..at).filter(|i| i % 3 == 1).map(|_| row));
    rows.dedup_by(|a, b| a == b);
    rows.retain(|r| r[0] != 7);
    rows.resize(at, row);
}
/// The channel module gets a unit of its own as well.
#[inline(never)]
pub fn cast<const N: usize>(tx: &tokio::sync::broadcast::Sender<[u32; N]>, row: [u32; N]) -> usize { tx.send(row).unwrap_or(0) }
#[inline(never)]
pub fn open<const N: usize>() -> tokio::sync::broadcast::Sender<[u32; N]> { tokio::sync::broadcast::channel(N).0 }
pub fn keep() {
    each!(cast 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    each!(open 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20);
    each!(edit 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
    each!(put 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250);
}
