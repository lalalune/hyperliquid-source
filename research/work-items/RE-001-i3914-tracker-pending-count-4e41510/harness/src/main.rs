//! How many open global votes a signer holds in a signature tracker. Equals the complete node #115 function 0x4e41510
//! outside relocation fields. Independent source; names are ours.
use base::{Address, Digest, L1Map, SatSum};
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
struct J;
#[inline(always)]
fn fl(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = fl(l);
        if f == 0 {
            base::je_malloc(l.size())
        } else {
            base::je_mallocx(l.size(), f)
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        base::je_sdallocx(p, l.size(), fl(l))
    }
}
#[global_allocator]
static G: J = J;

pub enum Signer<A, B> {
    First(A),
    Second(B),
}
/// The votes for one value: one map per kind of signer.
pub struct Votes<A, B, V> {
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}
impl<A: Ord, B: Ord, V> Votes<A, B, V> {
    fn contains(&self, s: &Signer<A, B>) -> bool {
        match s {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }
    }
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: L1Map<D, Votes<A, B, V>>,
}
impl<D, A, B, V> Record<D, A, B, V> {
    fn done(&self) -> Option<&D> {
        match &self.status {
            Status::Done(d) => Some(d),
            Status::Open => None,
        }
    }
}

pub mod tally {
    use super::*;
    /// Votes of `signer` for values other than the agreed one, over all records.
    pub fn count<K, D: Ord, A: Ord, B: Ord, V>(map: &L1Map<K, Record<D, A, B, V>>, signer: &Signer<A, B>) -> usize {
        map.iter()
            .map(|(_, r)| r)
            .map(|r| {
                let done = r.done();
                r.votes
                    .iter()
                    .filter(|(d, v)| done != Some(*d) && v.contains(signer))
                    .count()
            })
            .sat_sum()
    }
}

mod action;
mod vl1;
pub use action::VoteGlobalAction;
type VoteVotes = L1Map<(), Record<VoteGlobalAction, Digest, Address, ()>>;
#[no_mangle]
#[inline(never)]
fn cnt(m: &VoteVotes, s: &Signer<Digest, Address>) -> usize {
    tally::count(m, s)
}
#[no_mangle]
#[inline(never)]
fn pu(a: &L1Map<Digest, ()>, x: &mut [u64; 32]) {
    a.pad(x)
}
/// Build device, see README.md. No counterpart in the node.
#[inline(never)]
pub fn pad(x: &mut [u64; 32]) {
    x[0] = black_box(x[3].wrapping_mul(1));
    x[1] = black_box(x[10].wrapping_mul(3));
    x[2] = black_box(x[17].wrapping_mul(5));
    x[3] = black_box(x[24].wrapping_mul(7));
    x[4] = black_box(x[31].wrapping_mul(9));
    x[5] = black_box(x[6].wrapping_mul(11));
    x[6] = black_box(x[13].wrapping_mul(13));
    x[7] = black_box(x[20].wrapping_mul(15));
    x[8] = black_box(x[27].wrapping_mul(17));
    x[9] = black_box(x[2].wrapping_mul(19));
    x[10] = black_box(x[9].wrapping_mul(21));
    x[11] = black_box(x[16].wrapping_mul(23));
    x[12] = black_box(x[23].wrapping_mul(25));
    x[13] = black_box(x[30].wrapping_mul(27));
    x[14] = black_box(x[5].wrapping_mul(29));
    x[15] = black_box(x[12].wrapping_mul(31));
    x[16] = black_box(x[19].wrapping_mul(33));
    x[17] = black_box(x[26].wrapping_mul(35));
    x[18] = black_box(x[1].wrapping_mul(37));
    x[19] = black_box(x[8].wrapping_mul(39));
    x[20] = black_box(x[15].wrapping_mul(41));
    x[21] = black_box(x[22].wrapping_mul(43));
    x[22] = black_box(x[29].wrapping_mul(45));
    x[23] = black_box(x[4].wrapping_mul(47));
    x[24] = black_box(x[11].wrapping_mul(49));
    x[25] = black_box(x[18].wrapping_mul(51));
    x[26] = black_box(x[25].wrapping_mul(53));
    x[27] = black_box(x[0].wrapping_mul(55));
    x[28] = black_box(x[7].wrapping_mul(57));
    x[29] = black_box(x[14].wrapping_mul(59));
    x[30] = black_box(x[21].wrapping_mul(61));
    x[31] = black_box(x[28].wrapping_mul(63));
    x[0] = black_box(x[3].wrapping_mul(65));
    x[1] = black_box(x[10].wrapping_mul(67));
    x[2] = black_box(x[17].wrapping_mul(69));
    x[3] = black_box(x[24].wrapping_mul(71));
    x[4] = black_box(x[31].wrapping_mul(73));
    x[5] = black_box(x[6].wrapping_mul(75));
    x[6] = black_box(x[13].wrapping_mul(77));
    x[7] = black_box(x[20].wrapping_mul(79));
    x[8] = black_box(x[27].wrapping_mul(81));
    x[9] = black_box(x[2].wrapping_mul(83));
    x[10] = black_box(x[9].wrapping_mul(85));
    x[11] = black_box(x[16].wrapping_mul(87));
    x[12] = black_box(x[23].wrapping_mul(89));
    x[13] = black_box(x[30].wrapping_mul(91));
    x[14] = black_box(x[5].wrapping_mul(93));
    x[15] = black_box(x[12].wrapping_mul(95));
    x[16] = black_box(x[19].wrapping_mul(97));
    x[17] = black_box(x[26].wrapping_mul(99));
    x[18] = black_box(x[1].wrapping_mul(101));
    x[19] = black_box(x[8].wrapping_mul(103));
    x[20] = black_box(x[15].wrapping_mul(105));
    x[21] = black_box(x[22].wrapping_mul(107));
    x[22] = black_box(x[29].wrapping_mul(109));
    x[23] = black_box(x[4].wrapping_mul(111));
    x[24] = black_box(x[11].wrapping_mul(113));
    x[25] = black_box(x[18].wrapping_mul(115));
    x[26] = black_box(x[25].wrapping_mul(117));
    x[27] = black_box(x[0].wrapping_mul(119));
    x[28] = black_box(x[7].wrapping_mul(121));
    x[29] = black_box(x[14].wrapping_mul(123));
    x[30] = black_box(x[21].wrapping_mul(125));
    x[31] = black_box(x[28].wrapping_mul(127));
    x[0] = black_box(x[3].wrapping_mul(129));
    x[1] = black_box(x[10].wrapping_mul(131));
    x[2] = black_box(x[17].wrapping_mul(133));
    x[3] = black_box(x[24].wrapping_mul(135));
    x[4] = black_box(x[31].wrapping_mul(137));
    x[5] = black_box(x[6].wrapping_mul(139));
    x[6] = black_box(x[13].wrapping_mul(141));
    x[7] = black_box(x[20].wrapping_mul(143));
    x[8] = black_box(x[27].wrapping_mul(145));
    x[9] = black_box(x[2].wrapping_mul(147));
    x[10] = black_box(x[9].wrapping_mul(149));
    x[11] = black_box(x[16].wrapping_mul(151));
    x[12] = black_box(x[23].wrapping_mul(153));
    x[13] = black_box(x[30].wrapping_mul(155));
    x[14] = black_box(x[5].wrapping_mul(157));
    x[15] = black_box(x[12].wrapping_mul(159));
    x[16] = black_box(x[19].wrapping_mul(161));
    x[17] = black_box(x[26].wrapping_mul(163));
    x[18] = black_box(x[1].wrapping_mul(165));
    x[19] = black_box(x[8].wrapping_mul(167));
    x[20] = black_box(x[15].wrapping_mul(169));
    x[21] = black_box(x[22].wrapping_mul(171));
    x[22] = black_box(x[29].wrapping_mul(173));
    x[23] = black_box(x[4].wrapping_mul(175));
    x[24] = black_box(x[11].wrapping_mul(177));
    x[25] = black_box(x[18].wrapping_mul(179));
    x[26] = black_box(x[25].wrapping_mul(181));
    x[27] = black_box(x[0].wrapping_mul(183));
    x[28] = black_box(x[7].wrapping_mul(185));
    x[29] = black_box(x[14].wrapping_mul(187));
    x[30] = black_box(x[21].wrapping_mul(189));
    x[31] = black_box(x[28].wrapping_mul(191));
    x[0] = black_box(x[3].wrapping_mul(193));
    x[1] = black_box(x[10].wrapping_mul(195));
    x[2] = black_box(x[17].wrapping_mul(197));
    x[3] = black_box(x[24].wrapping_mul(199));
    x[4] = black_box(x[31].wrapping_mul(201));
    x[5] = black_box(x[6].wrapping_mul(203));
    x[6] = black_box(x[13].wrapping_mul(205));
    x[7] = black_box(x[20].wrapping_mul(207));
    x[8] = black_box(x[27].wrapping_mul(209));
    x[9] = black_box(x[2].wrapping_mul(211));
    x[10] = black_box(x[9].wrapping_mul(213));
    x[11] = black_box(x[16].wrapping_mul(215));
    x[12] = black_box(x[23].wrapping_mul(217));
    x[13] = black_box(x[30].wrapping_mul(219));
    x[14] = black_box(x[5].wrapping_mul(221));
    x[15] = black_box(x[12].wrapping_mul(223));
    x[16] = black_box(x[19].wrapping_mul(225));
    x[17] = black_box(x[26].wrapping_mul(227));
    x[18] = black_box(x[1].wrapping_mul(229));
    x[19] = black_box(x[8].wrapping_mul(231));
    x[20] = black_box(x[15].wrapping_mul(233));
    x[21] = black_box(x[22].wrapping_mul(235));
    x[22] = black_box(x[29].wrapping_mul(237));
    x[23] = black_box(x[4].wrapping_mul(239));
    x[24] = black_box(x[11].wrapping_mul(241));
    x[25] = black_box(x[18].wrapping_mul(243));
    x[26] = black_box(x[25].wrapping_mul(245));
    x[27] = black_box(x[0].wrapping_mul(247));
    x[28] = black_box(x[7].wrapping_mul(249));
    x[29] = black_box(x[14].wrapping_mul(251));
    x[30] = black_box(x[21].wrapping_mul(253));
    x[31] = black_box(x[28].wrapping_mul(255));
    x[0] = black_box(x[3].wrapping_mul(257));
    x[1] = black_box(x[10].wrapping_mul(259));
    x[2] = black_box(x[17].wrapping_mul(261));
    x[3] = black_box(x[24].wrapping_mul(263));
    x[4] = black_box(x[31].wrapping_mul(265));
    x[5] = black_box(x[6].wrapping_mul(267));
    x[6] = black_box(x[13].wrapping_mul(269));
    x[7] = black_box(x[20].wrapping_mul(271));
    x[8] = black_box(x[27].wrapping_mul(273));
    x[9] = black_box(x[2].wrapping_mul(275));
    x[10] = black_box(x[9].wrapping_mul(277));
    x[11] = black_box(x[16].wrapping_mul(279));
    x[12] = black_box(x[23].wrapping_mul(281));
    x[13] = black_box(x[30].wrapping_mul(283));
    x[14] = black_box(x[5].wrapping_mul(285));
    x[15] = black_box(x[12].wrapping_mul(287));
    x[16] = black_box(x[19].wrapping_mul(289));
    x[17] = black_box(x[26].wrapping_mul(291));
    x[18] = black_box(x[1].wrapping_mul(293));
    x[19] = black_box(x[8].wrapping_mul(295));
    x[20] = black_box(x[15].wrapping_mul(297));
    x[21] = black_box(x[22].wrapping_mul(299));
    x[22] = black_box(x[29].wrapping_mul(301));
    x[23] = black_box(x[4].wrapping_mul(303));
    x[24] = black_box(x[11].wrapping_mul(305));
    x[25] = black_box(x[18].wrapping_mul(307));
    x[26] = black_box(x[25].wrapping_mul(309));
    x[27] = black_box(x[0].wrapping_mul(311));
    x[28] = black_box(x[7].wrapping_mul(313));
    x[29] = black_box(x[14].wrapping_mul(315));
    x[30] = black_box(x[21].wrapping_mul(317));
    x[31] = black_box(x[28].wrapping_mul(319));
    x[0] = black_box(x[3].wrapping_mul(321));
    x[1] = black_box(x[10].wrapping_mul(323));
    x[2] = black_box(x[17].wrapping_mul(325));
    x[3] = black_box(x[24].wrapping_mul(327));
    x[4] = black_box(x[31].wrapping_mul(329));
    x[5] = black_box(x[6].wrapping_mul(331));
    x[6] = black_box(x[13].wrapping_mul(333));
    x[7] = black_box(x[20].wrapping_mul(335));
    x[8] = black_box(x[27].wrapping_mul(337));
    x[9] = black_box(x[2].wrapping_mul(339));
    x[10] = black_box(x[9].wrapping_mul(341));
    x[11] = black_box(x[16].wrapping_mul(343));
    x[12] = black_box(x[23].wrapping_mul(345));
    x[13] = black_box(x[30].wrapping_mul(347));
    x[14] = black_box(x[5].wrapping_mul(349));
    x[15] = black_box(x[12].wrapping_mul(351));
    x[16] = black_box(x[19].wrapping_mul(353));
    x[17] = black_box(x[26].wrapping_mul(355));
    x[18] = black_box(x[1].wrapping_mul(357));
    x[19] = black_box(x[8].wrapping_mul(359));
    x[20] = black_box(x[15].wrapping_mul(361));
    x[21] = black_box(x[22].wrapping_mul(363));
    x[22] = black_box(x[29].wrapping_mul(365));
    x[23] = black_box(x[4].wrapping_mul(367));
    x[24] = black_box(x[11].wrapping_mul(369));
    x[25] = black_box(x[18].wrapping_mul(371));
    x[26] = black_box(x[25].wrapping_mul(373));
    x[27] = black_box(x[0].wrapping_mul(375));
    x[28] = black_box(x[7].wrapping_mul(377));
    x[29] = black_box(x[14].wrapping_mul(379));
    x[30] = black_box(x[21].wrapping_mul(381));
    x[31] = black_box(x[28].wrapping_mul(383));
    x[0] = black_box(x[3].wrapping_mul(385));
    x[1] = black_box(x[10].wrapping_mul(387));
    x[2] = black_box(x[17].wrapping_mul(389));
    x[3] = black_box(x[24].wrapping_mul(391));
    x[4] = black_box(x[31].wrapping_mul(393));
    x[5] = black_box(x[6].wrapping_mul(395));
    x[6] = black_box(x[13].wrapping_mul(397));
    x[7] = black_box(x[20].wrapping_mul(399));
    x[8] = black_box(x[27].wrapping_mul(401));
    x[9] = black_box(x[2].wrapping_mul(403));
    x[10] = black_box(x[9].wrapping_mul(405));
    x[11] = black_box(x[16].wrapping_mul(407));
    x[12] = black_box(x[23].wrapping_mul(409));
    x[13] = black_box(x[30].wrapping_mul(411));
    x[14] = black_box(x[5].wrapping_mul(413));
    x[15] = black_box(x[12].wrapping_mul(415));
    x[16] = black_box(x[19].wrapping_mul(417));
    x[17] = black_box(x[26].wrapping_mul(419));
    x[18] = black_box(x[1].wrapping_mul(421));
    x[19] = black_box(x[8].wrapping_mul(423));
    x[20] = black_box(x[15].wrapping_mul(425));
    x[21] = black_box(x[22].wrapping_mul(427));
    x[22] = black_box(x[29].wrapping_mul(429));
    x[23] = black_box(x[4].wrapping_mul(431));
    x[24] = black_box(x[11].wrapping_mul(433));
    x[25] = black_box(x[18].wrapping_mul(435));
    x[26] = black_box(x[25].wrapping_mul(437));
    x[27] = black_box(x[0].wrapping_mul(439));
    x[28] = black_box(x[7].wrapping_mul(441));
    x[29] = black_box(x[14].wrapping_mul(443));
    x[30] = black_box(x[21].wrapping_mul(445));
    x[31] = black_box(x[28].wrapping_mul(447));
    x[0] = black_box(x[3].wrapping_mul(449));
    x[1] = black_box(x[10].wrapping_mul(451));
    x[2] = black_box(x[17].wrapping_mul(453));
    x[3] = black_box(x[24].wrapping_mul(455));
    x[4] = black_box(x[31].wrapping_mul(457));
    x[5] = black_box(x[6].wrapping_mul(459));
    x[6] = black_box(x[13].wrapping_mul(461));
    x[7] = black_box(x[20].wrapping_mul(463));
    x[8] = black_box(x[27].wrapping_mul(465));
    x[9] = black_box(x[2].wrapping_mul(467));
    x[10] = black_box(x[9].wrapping_mul(469));
    x[11] = black_box(x[16].wrapping_mul(471));
    x[12] = black_box(x[23].wrapping_mul(473));
    x[13] = black_box(x[30].wrapping_mul(475));
    x[14] = black_box(x[5].wrapping_mul(477));
    x[15] = black_box(x[12].wrapping_mul(479));
    x[16] = black_box(x[19].wrapping_mul(481));
    x[17] = black_box(x[26].wrapping_mul(483));
    x[18] = black_box(x[1].wrapping_mul(485));
    x[19] = black_box(x[8].wrapping_mul(487));
    x[20] = black_box(x[15].wrapping_mul(489));
    x[21] = black_box(x[22].wrapping_mul(491));
    x[22] = black_box(x[29].wrapping_mul(493));
    x[23] = black_box(x[4].wrapping_mul(495));
    x[24] = black_box(x[11].wrapping_mul(497));
    x[25] = black_box(x[18].wrapping_mul(499));
    x[26] = black_box(x[25].wrapping_mul(501));
    x[27] = black_box(x[0].wrapping_mul(503));
    x[28] = black_box(x[7].wrapping_mul(505));
    x[29] = black_box(x[14].wrapping_mul(507));
    x[30] = black_box(x[21].wrapping_mul(509));
    x[31] = black_box(x[28].wrapping_mul(511));
    x[0] = black_box(x[3].wrapping_mul(513));
    x[1] = black_box(x[10].wrapping_mul(515));
    x[2] = black_box(x[17].wrapping_mul(517));
    x[3] = black_box(x[24].wrapping_mul(519));
    x[4] = black_box(x[31].wrapping_mul(521));
    x[5] = black_box(x[6].wrapping_mul(523));
    x[6] = black_box(x[13].wrapping_mul(525));
    x[7] = black_box(x[20].wrapping_mul(527));
    x[8] = black_box(x[27].wrapping_mul(529));
    x[9] = black_box(x[2].wrapping_mul(531));
    x[10] = black_box(x[9].wrapping_mul(533));
    x[11] = black_box(x[16].wrapping_mul(535));
    x[12] = black_box(x[23].wrapping_mul(537));
    x[13] = black_box(x[30].wrapping_mul(539));
    x[14] = black_box(x[5].wrapping_mul(541));
    x[15] = black_box(x[12].wrapping_mul(543));
    x[16] = black_box(x[19].wrapping_mul(545));
    x[17] = black_box(x[26].wrapping_mul(547));
    x[18] = black_box(x[1].wrapping_mul(549));
    x[19] = black_box(x[8].wrapping_mul(551));
    x[20] = black_box(x[15].wrapping_mul(553));
    x[21] = black_box(x[22].wrapping_mul(555));
    x[22] = black_box(x[29].wrapping_mul(557));
    x[23] = black_box(x[4].wrapping_mul(559));
    x[24] = black_box(x[11].wrapping_mul(561));
    x[25] = black_box(x[18].wrapping_mul(563));
    x[26] = black_box(x[25].wrapping_mul(565));
    x[27] = black_box(x[0].wrapping_mul(567));
    x[28] = black_box(x[7].wrapping_mul(569));
    x[29] = black_box(x[14].wrapping_mul(571));
    x[30] = black_box(x[21].wrapping_mul(573));
    x[31] = black_box(x[28].wrapping_mul(575));
    x[0] = black_box(x[3].wrapping_mul(577));
    x[1] = black_box(x[10].wrapping_mul(579));
    x[2] = black_box(x[17].wrapping_mul(581));
    x[3] = black_box(x[24].wrapping_mul(583));
    x[4] = black_box(x[31].wrapping_mul(585));
    x[5] = black_box(x[6].wrapping_mul(587));
    x[6] = black_box(x[13].wrapping_mul(589));
    x[7] = black_box(x[20].wrapping_mul(591));
    x[8] = black_box(x[27].wrapping_mul(593));
    x[9] = black_box(x[2].wrapping_mul(595));
    x[10] = black_box(x[9].wrapping_mul(597));
    x[11] = black_box(x[16].wrapping_mul(599));
}
fn main() {
    pad(&mut [1; 32]);
    black_box((cnt as *const (), pu as *const ()));
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub base_types::Address);
