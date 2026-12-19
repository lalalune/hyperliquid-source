#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

/// 20-byte address with the impl-serde `impl_fixed_hash_serde!` Serialize shape (0x-prefixed lowercase hex string).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct H160(pub [u8; 20]);

impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 2 + 2 * 20];
        serialize_raw(&mut slice, &self.0, serializer)
    }
}

pub fn serialize_raw<S: Serializer>(slice: &mut [u8], bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        serializer.serialize_str("0x")
    } else {
        serializer.serialize_str(hl_l1s_maser_util::to_hex_raw(slice, bytes, false))
    }
}

pub mod agent_tracker {
    use super::*;

    // RE-001-i3925-p01-agent-time-inline: Time is defined in this crate (not in util), so its newtype
    // serialize_newtype_struct folds into the agent serializers and only collect_str stays out of line.
    #[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Time(pub chrono::NaiveDateTime);

    /// Layout lever: sizes the agent_tracker codegen unit.
    pub fn filler(x: u64) -> u64 {
        match x % 100 {
            0 => x.wrapping_mul(0).rotate_left(0),
            1 => x.wrapping_mul(427799).rotate_left(1),
            2 => x.wrapping_mul(855598).rotate_left(2),
            3 => x.wrapping_mul(283394).rotate_left(3),
            4 => x.wrapping_mul(711193).rotate_left(4),
            5 => x.wrapping_mul(138989).rotate_left(5),
            6 => x.wrapping_mul(566788).rotate_left(6),
            7 => x.wrapping_mul(994587).rotate_left(7),
            8 => x.wrapping_mul(422383).rotate_left(8),
            9 => x.wrapping_mul(850182).rotate_left(9),
            10 => x.wrapping_mul(277978).rotate_left(10),
            11 => x.wrapping_mul(705777).rotate_left(11),
            12 => x.wrapping_mul(133573).rotate_left(12),
            13 => x.wrapping_mul(561372).rotate_left(13),
            14 => x.wrapping_mul(989171).rotate_left(14),
            15 => x.wrapping_mul(416967).rotate_left(15),
            16 => x.wrapping_mul(844766).rotate_left(16),
            17 => x.wrapping_mul(272562).rotate_left(17),
            18 => x.wrapping_mul(700361).rotate_left(18),
            19 => x.wrapping_mul(128157).rotate_left(19),
            20 => x.wrapping_mul(555956).rotate_left(20),
            21 => x.wrapping_mul(983755).rotate_left(21),
            22 => x.wrapping_mul(411551).rotate_left(22),
            23 => x.wrapping_mul(839350).rotate_left(23),
            24 => x.wrapping_mul(267146).rotate_left(24),
            25 => x.wrapping_mul(694945).rotate_left(25),
            26 => x.wrapping_mul(122741).rotate_left(26),
            27 => x.wrapping_mul(550540).rotate_left(27),
            28 => x.wrapping_mul(978339).rotate_left(28),
            29 => x.wrapping_mul(406135).rotate_left(29),
            30 => x.wrapping_mul(833934).rotate_left(30),
            31 => x.wrapping_mul(261730).rotate_left(31),
            32 => x.wrapping_mul(689529).rotate_left(32),
            33 => x.wrapping_mul(117325).rotate_left(33),
            34 => x.wrapping_mul(545124).rotate_left(34),
            35 => x.wrapping_mul(972923).rotate_left(35),
            36 => x.wrapping_mul(400719).rotate_left(36),
            37 => x.wrapping_mul(828518).rotate_left(37),
            38 => x.wrapping_mul(256314).rotate_left(38),
            39 => x.wrapping_mul(684113).rotate_left(39),
            40 => x.wrapping_mul(111909).rotate_left(40),
            41 => x.wrapping_mul(539708).rotate_left(41),
            42 => x.wrapping_mul(967507).rotate_left(42),
            43 => x.wrapping_mul(395303).rotate_left(43),
            44 => x.wrapping_mul(823102).rotate_left(44),
            45 => x.wrapping_mul(250898).rotate_left(45),
            46 => x.wrapping_mul(678697).rotate_left(46),
            47 => x.wrapping_mul(106493).rotate_left(47),
            48 => x.wrapping_mul(534292).rotate_left(48),
            49 => x.wrapping_mul(962091).rotate_left(49),
            50 => x.wrapping_mul(389887).rotate_left(50),
            51 => x.wrapping_mul(817686).rotate_left(51),
            52 => x.wrapping_mul(245482).rotate_left(52),
            53 => x.wrapping_mul(673281).rotate_left(53),
            54 => x.wrapping_mul(101077).rotate_left(54),
            55 => x.wrapping_mul(528876).rotate_left(55),
            56 => x.wrapping_mul(956675).rotate_left(56),
            57 => x.wrapping_mul(384471).rotate_left(57),
            58 => x.wrapping_mul(812270).rotate_left(58),
            59 => x.wrapping_mul(240066).rotate_left(59),
            60 => x.wrapping_mul(667865).rotate_left(60),
            61 => x.wrapping_mul(95661).rotate_left(61),
            62 => x.wrapping_mul(523460).rotate_left(62),
            63 => x.wrapping_mul(951259).rotate_left(0),
            64 => x.wrapping_mul(379055).rotate_left(1),
            65 => x.wrapping_mul(806854).rotate_left(2),
            66 => x.wrapping_mul(234650).rotate_left(3),
            67 => x.wrapping_mul(662449).rotate_left(4),
            68 => x.wrapping_mul(90245).rotate_left(5),
            69 => x.wrapping_mul(518044).rotate_left(6),
            70 => x.wrapping_mul(945843).rotate_left(7),
            71 => x.wrapping_mul(373639).rotate_left(8),
            72 => x.wrapping_mul(801438).rotate_left(9),
            73 => x.wrapping_mul(229234).rotate_left(10),
            74 => x.wrapping_mul(657033).rotate_left(11),
            75 => x.wrapping_mul(84829).rotate_left(12),
            76 => x.wrapping_mul(512628).rotate_left(13),
            77 => x.wrapping_mul(940427).rotate_left(14),
            78 => x.wrapping_mul(368223).rotate_left(15),
            79 => x.wrapping_mul(796022).rotate_left(16),
            80 => x.wrapping_mul(223818).rotate_left(17),
            81 => x.wrapping_mul(651617).rotate_left(18),
            82 => x.wrapping_mul(79413).rotate_left(19),
            83 => x.wrapping_mul(507212).rotate_left(20),
            84 => x.wrapping_mul(935011).rotate_left(21),
            85 => x.wrapping_mul(362807).rotate_left(22),
            86 => x.wrapping_mul(790606).rotate_left(23),
            87 => x.wrapping_mul(218402).rotate_left(24),
            88 => x.wrapping_mul(646201).rotate_left(25),
            89 => x.wrapping_mul(73997).rotate_left(26),
            90 => x.wrapping_mul(501796).rotate_left(27),
            91 => x.wrapping_mul(929595).rotate_left(28),
            92 => x.wrapping_mul(357391).rotate_left(29),
            93 => x.wrapping_mul(785190).rotate_left(30),
            94 => x.wrapping_mul(212986).rotate_left(31),
            95 => x.wrapping_mul(640785).rotate_left(32),
            96 => x.wrapping_mul(68581).rotate_left(33),
            97 => x.wrapping_mul(496380).rotate_left(34),
            98 => x.wrapping_mul(924179).rotate_left(35),
            99 => x.wrapping_mul(351975).rotate_left(36),
            _ => x,
        }
    }

    #[derive(Serialize)]
    pub struct MainAgent {
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }

    #[derive(Serialize)]
    pub struct ExtraAgent {
        #[serde(rename = "n", skip_serializing_if = "String::is_empty")]
        pub name: String,
        #[serde(rename = "v", skip_serializing_if = "Option::is_none")]
        pub valid_until: Option<Time>,
        #[serde(rename = "a")]
        pub address: H160,
    }
}
pub use agent_tracker::*;

pub fn anchor_all() {
    let a: MainAgent = MainAgent { valid_until: black_box(None), address: black_box(H160::default()) };
    black_box(rmp_serde::to_vec_named(&a).ok());
    let mut buf = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut buf, &a).ok());
    black_box(buf);
    let mut se = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(a.serialize(&mut se).ok());
    black_box(se.into_inner());
    // Extra user (build device): keeps the owned-Vec MainAgent serializer out of line.
    let va: Vec<MainAgent> = (0..black_box(3usize)).map(|_| MainAgent { valid_until: black_box(None), address: black_box(H160::default()) }).collect();
    let mut s3 = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(va.serialize(&mut s3).ok());
    black_box(s3.into_inner());
    let x: ExtraAgent = ExtraAgent { name: black_box(String::new()), valid_until: black_box(None), address: black_box(H160::default()) };
    let mut sx = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    black_box(x.serialize(&mut sx).ok());
    black_box(sx.into_inner());
    let mut bx2 = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut bx2, &x).ok());
    black_box(bx2);
    let t = black_box(Time(NaiveDateTime::MIN));
    let mut b2 = Vec::new();
    black_box(rmp_serde::encode::write_named(&mut b2, &t).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &(t, t)).ok());
    black_box(rmp_serde::encode::write_named(&mut b2, &vec![t; 3]).ok());
    black_box(agent_tracker::filler(black_box(3)));
    black_box(b2);
}
