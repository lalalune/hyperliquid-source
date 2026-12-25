#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use std::sync::LazyLock;

pub type User = [u8; 20];

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time12 { pub a: u32, pub b: u32, pub c: u32 }

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UserAbstraction {
    Default = 0,
    Disabled = 1,
    DexAbstraction = 2,
    PortfolioMargin = 3,
    UnifiedAccount = 4,
}

#[repr(C)]
pub struct UserState {
    pub pad0: [u8; 0x3c],
    pub abstraction: UserAbstraction,
    pub pad1: [u8; 3],
}

pub static DEFAULT_USER_STATE: LazyLock<UserState> = LazyLock::new(|| {
    black_box(UserState {
        pad0: [0; 0x3c],
        abstraction: UserAbstraction::Default,
        pad1: [0; 3],
    })
});

#[repr(C)]
pub struct RateLimiter { pub data: [u64; 3] }
impl RateLimiter {
    #[inline(never)]
    pub fn check(&mut self, time: &Time12, a: u64, b: u64) -> bool {
        if black_box(false) { panic!() }
        black_box((self, time, a, b));
        black_box(true)
    }
}

#[repr(C)]
pub struct UserRateLimiters {
    pub lim0: RateLimiter,
    pub lim1: RateLimiter,
    pub count: u64,
}

#[repr(C)]
pub struct Clearinghouse {
    pub pad0: [u8; 0x58],
    pub collateral_token: u64,
    pub pad1: [u8; 0x510 - 0x60],
}

impl Clearinghouse {
    #[inline(never)]
    pub fn modify_u64(&mut self, mut user: User, asset: usize, arg: u64) -> Result<u64, L1Err> {
        if black_box(false) { panic!() }
        user[0] ^= 1; black_box((self, &mut user, asset, arg));
        black_box(Ok(0))
    }
    #[inline(never)]
    pub fn modify_f64(&mut self, mut user: User, asset: usize, arg: f64) -> Result<u64, L1Err> {
        if black_box(false) { panic!() }
        user[0] ^= 1; black_box((self, &mut user, asset, arg));
        black_box(Ok(0))
    }
    #[inline(never)]
    pub fn modify_u32x2(&mut self, mut user: User, asset: usize, a: bool, b: u32) -> Result<u64, L1Err> {
        if black_box(false) { panic!() }
        user[0] ^= 1; black_box((self, &mut user, asset, a, b));
        black_box(Ok(0))
    }
}

pub struct PerpDexs {
    pub dexs: Vec<Clearinghouse>,
}

impl PerpDexs {
    #[inline]
    pub fn clearinghouse_inl(&self, pdi: usize) -> &Clearinghouse {
        self.dexs.get(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    #[inline]
    pub fn clearinghouse_mut_inl(&mut self, pdi: usize) -> &mut Clearinghouse {
        self.dexs.get_mut(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    #[inline(never)]
    pub fn clearinghouse_ool(&self, pdi: usize) -> &Clearinghouse {
        self.dexs.get(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    #[inline(never)]
    pub fn clearinghouse_mut_ool(&mut self, pdi: usize) -> &mut Clearinghouse {
        self.dexs.get_mut(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    pub fn clearinghouse(&self, pdi: usize) -> &Clearinghouse {
        self.dexs.get(pdi).ok_or(L1Err::NoDex).unwrap()
    }
    pub fn clearinghouse_mut(&mut self, pdi: usize) -> &mut Clearinghouse {
        self.dexs.get_mut(pdi).ok_or(L1Err::NoDex).unwrap()
    }
}

// Shared error enum. Only its size (0x70), alignment (16), `u16` tag and the
// discriminants produced by the vault/sub-account functions are established;
// every other variant is a numbered placeholder that reserves its tag value.


#[repr(u16)]
pub enum L1Err {
    Payload([u128; 6]) = 0,
    /// Gives the enum drop glue (the target error is not `Copy`).
    V1(String) = 1,
    V2 = 2,
    V3 = 3,
    V4 = 4,
    V5 = 5,
    V6 = 6,
    V7 = 7,
    V8 = 8,
    V9 = 9,
    V10 = 10,
    V11 = 11,
    V12 = 12,
    V13 = 13,
    V14 = 14,
    V15 = 15,
    V16 = 16,
    V17 = 17,
    V18 = 18,
    V19 = 19,
    V20 = 20,
    V21 = 21,
    V22 = 22,
    V23 = 23,
    VaultUserExists = 24,
    V25 = 25,
    V26 = 26,
    V27 = 27,
    V28 = 28,
    V29 = 29,
    UserHasState = 30,
    V31 = 31,
    V32 = 32,
    V33 = 33,
    V34 = 34,
    V35 = 35,
    V36 = 36,
    V37 = 37,
    V38 = 38,
    V39 = 39,
    V40 = 40,
    V41 = 41,
    V42 = 42,
    V43 = 43,
    V44 = 44,
    V45 = 45,
    V46 = 46,
    V47 = 47,
    V48 = 48,
    V49 = 49,
    V50 = 50,
    V51 = 51,
    V52 = 52,
    V53 = 53,
    V54 = 54,
    V55 = 55,
    V56 = 56,
    V57 = 57,
    V58 = 58,
    V59 = 59,
    V60 = 60,
    V61(Box<dyn std::any::Any + Send>) = 61,
    V62(String) = 62,
    V63 = 63,
    V64 = 64,
    V65 = 65,
    V66 = 66,
    V67 = 67,
    V68 = 68,
    V69 = 69,
    V70(Vec<u64>) = 70,
    V71 = 71,
    V72 = 72,
    V73 = 73,
    V74 = 74,
    V75 = 75,
    V76 = 76,
    V77 = 77,
    V78 = 78,
    V79 = 79,
    V80(std::sync::Arc<u64>) = 80,
    V81 = 81,
    V82 = 82,
    V83 = 83,
    V84 = 84,
    V85 = 85,
    V86 = 86,
    V87 = 87,
    V88 = 88,
    V89 = 89,
    V90(Vec<String>) = 90,
    V91 = 91,
    V92 = 92,
    V93 = 93,
    V94 = 94,
    V95 = 95,
    V96 = 96,
    V97 = 97,
    V98 = 98,
    V99 = 99,
    V100(Box<[u64; 9]>) = 100,
    V101 = 101,
    V102 = 102,
    V103 = 103,
    V104 = 104,
    V105 = 105,
    V106 = 106,
    V107 = 107,
    V108 = 108,
    V109 = 109,
    V110 = 110,
    V111 = 111,
    V112 = 112,
    V113 = 113,
    V114 = 114,
    V115 = 115,
    V116 = 116,
    V117 = 117,
    V118 = 118,
    V119 = 119,
    V120 = 120,
    V121 = 121,
    V122 = 122,
    V123 = 123,
    V124 = 124,
    V125 = 125,
    V126 = 126,
    V127 = 127,
    V128 = 128,
    SubVaultLeader = 129,
    V130 = 130,
    V131 = 131,
    V132 = 132,
    V133 = 133,
    V134 = 134,
    V135 = 135,
    V136 = 136,
    V137 = 137,
    V138 = 138,
    V139 = 139,
    V140 = 140,
    V141 = 141,
    V142 = 142,
    V143 = 143,
    V144 = 144,
    V145 = 145,
    V146 = 146,
    V147 = 147,
    V148 = 148,
    V149 = 149,
    V150 = 150,
    V151 = 151,
    V152 = 152,
    V153 = 153,
    V154 = 154,
    V155 = 155,
    V156 = 156,
    V157 = 157,
    V158 = 158,
    V159 = 159,
    V160 = 160,
    V161 = 161,
    V162 = 162,
    V163 = 163,
    V164 = 164,
    V165 = 165,
    V166 = 166,
    V167 = 167,
    V168 = 168,
    V169 = 169,
    V170 = 170,
    V171 = 171,
    V172 = 172,
    V173 = 173,
    V174 = 174,
    V175 = 175,
    V176 = 176,
    V177 = 177,
    V178 = 178,
    V179 = 179,
    V180 = 180,
    V181 = 181,
    V182 = 182,
    V183 = 183,
    V184 = 184,
    V185 = 185,
    V186 = 186,
    V187 = 187,
    V188 = 188,
    V189 = 189,
    V190 = 190,
    V191 = 191,
    V192 = 192,
    V193 = 193,
    V194 = 194,
    V195 = 195,
    V196 = 196,
    V197 = 197,
    V198 = 198,
    V199 = 199,
    V200 = 200,
    V201 = 201,
    V202 = 202,
    V203 = 203,
    V204 = 204,
    V205 = 205,
    V206 = 206,
    V207 = 207,
    V208 = 208,
    V209 = 209,
    V210 = 210,
    V211 = 211,
    V212 = 212,
    V213 = 213,
    V214 = 214,
    V215 = 215,
    V216 = 216,
    V217 = 217,
    V218 = 218,
    V219 = 219,
    V220 = 220,
    V221 = 221,
    V222 = 222,
    V223 = 223,
    V224 = 224,
    V225 = 225,
    V226 = 226,
    V227 = 227,
    V228 = 228,
    TooManySubAccounts = 229,
    DuplicateSubAccountName = 230,
    SubAccountExists = 231,
    InvalidSubAccountName = 232,
    V233 = 233,
    V234 = 234,
    SubAccountNotFound {
        user: User,
        sub_account_user: User,
    } = 235,
    NotEnoughVolume(f64) = 236,
    V237 = 237,
    V238 = 238,
    V239 = 239,
    V240((String, Vec<u128>)) = 240,
    V241 = 241,
    V242 = 242,
    V243 = 243,
    V244 = 244,
    V245 = 245,
    V246 = 246,
    V247 = 247,
    V248 = 248,
    V249 = 249,
    V250(String) = 250,
    V251 = 251,
    V252 = 252,
    V253 = 253,
    V254 = 254,
    V255 = 255,
    V256 = 256,
    V257 = 257,
    V258 = 258,
    V259 = 259,
    V260 = 260,
    V261 = 261,
    V262 = 262,
    V263 = 263,
    V264 = 264,
    V265 = 265,
    V266 = 266,
    V267 = 267,
    V268 = 268,
    V269 = 269,
    V270 = 270,
    V271 = 271,
    V272 = 272,
    V273 = 273,
    V274 = 274,
    V275 = 275,
    V276 = 276,
    V277 = 277,
    V278 = 278,
    V279 = 279,
    V280 = 280,
    V281 = 281,
    V282 = 282,
    V283 = 283,
    V284 = 284,
    V285 = 285,
    V286 = 286,
    V287 = 287,
    V288 = 288,
    V289 = 289,
    V290 = 290,
    V291 = 291,
    V292 = 292,
    V293 = 293,
    V294 = 294,
    V295 = 295,
    V296 = 296,
    V297 = 297,
    V298 = 298,
    V299 = 299,
    V300 = 300,
    V301 = 301,
    V302 = 302,
    V303 = 303,
    V304 = 304,
    V305 = 305,
    V306 = 306,
    V307 = 307,
    V308 = 308,
    V309 = 309,
    V310 = 310,
    V311 = 311,
    V312 = 312,
    V313 = 313,
    V314 = 314,
    V315 = 315,
    V316 = 316,
    V317 = 317,
    V318 = 318,
    V319 = 319,
    V320 = 320,
    V321 = 321,
    V322 = 322,
    V323 = 323,
    V324 = 324,
    V325 = 325,
    V326 = 326,
    V327 = 327,
    V328 = 328,
    V329 = 329,
    V330 = 330,
    V331 = 331,
    V332 = 332,
    V333 = 333,
    V334 = 334,
    V335 = 335,
    V336 = 336,
    V337 = 337,
    V338 = 338,
    V339 = 339,
    AmountTooLarge(u64) = 340,
    V341 = 341,
    NoDex = 342,
    V343 = 343,
    /// Unit variant: `Invalid input length` (Display ignores any payload).
    NameTooLong = 344,
    V345 = 345,
    V346 = 346,
    V347 = 347,
    V348 = 348,
    V349 = 349,
    V350 = 350,
    V351 = 351,
    /// The drop glue 0x2aae850 passes the address of this payload (+0x10) to 0x2ab9db0.
    V352(Opaque) = 352,
    V353 = 353,
    V354 = 354,
    V355 = 355,
    V356 = 356,
    V357 = 357,
    V358 = 358,
    V359 = 359,
    V360 = 360,
    V361 = 361,
    V362 = 362,
    V363 = 363,
    V364 = 364,
    V365 = 365,
    V366 = 366,
    V367(String) = 367,
    V368 = 368,
    V369 = 369,
    V370 = 370,
    V371 = 371,
    V372 = 372,
    V373 = 373,
    V374 = 374,
    V375 = 375,
    V376 = 376,
    V377 = 377,
    V378 = 378,
    V379 = 379,
    V380 = 380,
    V381(String) = 381,
    V382 = 382,
    V383 = 383,
    V384 = 384,
    V385 = 385,
    V386 = 386,
    V387 = 387,
    V388 = 388,
    V389 = 389,
    Limited = 390,
    V391 = 391,
    V392(Option<String>) = 392,
    V393 = 393,
    V394 = 394,
    V395 = 395,
    V396 = 396,
    V397 = 397,
    V398 = 398,
    V399 = 399,
    V400 = 400,
    V401 = 401,
    V402 = 402,
    V403 = 403,
    V404 = 404,
    V405 = 405,
    V406 = 406,
    V407 = 407,
    V408 = 408,
    V409 = 409,
    V410 = 410,
    V411 = 411,
    V412 = 412,
    V413 = 413,
    V414 = 414,
    V415 = 415,
    V416 = 416,
    V417 = 417,
}

/// Stand-in for the payload dropped out of line by 0x2ab9db0; only its position is established.
#[repr(align(16))]
pub struct Opaque(u64);
impl Drop for Opaque {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!()
        }
        std::hint::black_box(self);
    }
}

impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("e")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn abi_layouts_match_node115() {
        assert_eq!(size_of::<User>(), 20);
        assert_eq!(size_of::<Time12>(), 12);
        assert_eq!(align_of::<Time12>(), 4);
        assert_eq!(size_of::<UserState>(), 0x40);
        assert_eq!(size_of::<Clearinghouse>(), 0x510);
        assert_eq!(size_of::<L1Err>(), 0x70);
        assert_eq!(align_of::<L1Err>(), 16);
        assert_eq!(UserAbstraction::Default as u8, 0);
        assert_eq!(UserAbstraction::Disabled as u8, 1);
        assert_eq!(UserAbstraction::DexAbstraction as u8, 2);
        assert_eq!(UserAbstraction::PortfolioMargin as u8, 3);
        assert_eq!(UserAbstraction::UnifiedAccount as u8, 4);
    }

    #[test]
    fn perp_dexs_lookup_valid_and_oob() {
        let ch = Clearinghouse {
            pad0: [0; 0x58],
            collateral_token: 42,
            pad1: [0; 0x510 - 0x60],
        };
        let mut p = PerpDexs { dexs: vec![ch] };
        assert_eq!(p.clearinghouse_inl(0).collateral_token, 42);
        assert_eq!(p.clearinghouse_mut_inl(0).collateral_token, 42);
        assert_eq!(p.clearinghouse_ool(0).collateral_token, 42);
        assert_eq!(p.clearinghouse_mut_ool(0).collateral_token, 42);
    }
}
