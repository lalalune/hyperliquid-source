//! node_slow_abci_engine runner: ProfiledRwLock::with_thresholds (net_utils/src/rw_lock.rs) inlined into the
//! runner constructor. Field offsets are the ones node 115 stores (see README).
use boundary::{L1Map, LockId, PROFILING, Primary, Profile, Secondary, Secs, build_worker_pool, profile};
use parking_lot::RwLock;
use rayon_core::ThreadPool;
use std::{collections::BTreeMap, hint::black_box, sync::atomic::Ordering, time::Instant};

pub const APPLY_BLOCK: &str = "compute_write/spawn_slow_abci_driver_apply_block";

/// 0x470-byte protected value; drop 0x56419c0.
#[repr(C)]
pub struct Engine {
    pub words: [u64; 142],
}

impl Drop for Engine {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.words);
    }
}

#[repr(C)]
pub struct Tracking {
    pub opaque: [u64; 31],
    pub origin: Instant,
}

/// Four qwords 0, 60000, 525600, 0.
#[repr(C)]
pub struct Budget {
    pub start: u64,
    pub period_ms: u64,
    pub slots: u64,
    pub used: u64,
}

impl Budget {
    #[inline]
    pub const fn new() -> Self {
        Budget { start: 0, period_ms: 60_000, slots: 525_600, used: 0 }
    }
}

#[repr(C)]
pub struct Lock<T> {
    pub head: Option<u64>,
    pub name: String,
    pub tracking: Option<Tracking>,
    pub id: LockId,
    pub read: Profile<&'static str>,
    pub write: Profile<&'static str>,
    pub inner: RwLock<T>,
    pub budget: Budget,
    pub enabled: bool,
}

impl<T> Lock<T> {
    pub fn with_thresholds(value: T, name: &str, primary: Option<Primary>, secondary: Option<Secondary>) -> Self {
        let inner = RwLock::new(value);
        let owned = name.to_owned();
        let enabled = PROFILING.load(Ordering::Relaxed);
        let id = LockId::new(name.to_owned());
        let read = profile(name, true, primary.clone(), secondary.clone());
        let write = profile(name, false, primary, secondary);
        Lock { head: None, name: owned, tracking: None, id, read, write, inner, budget: Budget::new(), enabled }
    }
}

#[repr(C)]
pub struct Runner {
    pub lock: Lock<Engine>,
    pub pool: ThreadPool,
    pub budget: Budget,
}

const _: () = assert!(std::mem::offset_of!(Runner, pool) == 0xb48);
const _: () = assert!(std::mem::size_of::<Lock<Engine>>() == 0xb48);

/// One threshold for the apply-block compute key.
#[inline]
pub(crate) fn limits<V>(v: V) -> L1Map<&'static str, V> {
    let mut m = BTreeMap::new();
    m.insert(APPLY_BLOCK, v);
    L1Map::from_iter(m)
}

/// Other users of the two insert instances (node 115 calls 0x51d4530 and 0x51d4df0 from several places).
#[inline(never)]
pub fn other_inserts(a: &mut BTreeMap<&'static str, f64>, b: &mut BTreeMap<&'static str, Secs>, k: &'static str, v: f64) {
    a.insert(k, v);
    b.insert(k, Secs(v));
}

/// Other users of the threshold drops (build device: node 115 keeps 0x5624390 and 0x5643d10 out of line).
#[inline(never)]
pub fn other_drops(a: Option<Primary>, b: Option<Secondary>) {
    drop(black_box(a));
    drop(black_box(b));
}

pub fn keep() {
    black_box(other_drops as fn(Option<Primary>, Option<Secondary>));
    black_box(Runner::new as fn(Engine, &str) -> Runner);
    black_box(other_inserts as fn(&mut BTreeMap<&'static str, f64>, &mut BTreeMap<&'static str, Secs>, &'static str, f64));
}

/// Build device, not node code: a large non-generic function that keeps this module's codegen unit
/// large enough that it receives no merges (see README, Codegen units).
#[inline(never)]
pub fn company(mut a: u64, b: u64) -> u64 {
    a = black_box(a.wrapping_mul(3).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(5).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(7).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(9).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(11).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(13).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(15).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(17).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(19).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(21).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(23).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(25).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(27).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(29).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(31).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(33).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(35).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(37).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(39).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(41).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(43).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(45).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(47).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(49).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(51).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(53).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(55).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(57).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(59).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(61).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(63).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(65).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(67).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(69).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(71).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(73).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(75).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(77).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(79).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(81).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(83).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(85).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(87).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(89).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(91).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(93).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(95).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(97).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(99).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(101).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(103).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(105).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(107).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(109).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(111).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(113).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(115).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(117).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(119).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(121).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(123).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(125).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(127).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(129).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(131).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(133).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(135).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(137).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(139).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(141).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(143).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(145).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(147).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(149).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(151).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(153).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(155).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(157).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(159).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(161).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(163).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(165).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(167).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(169).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(171).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(173).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(175).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(177).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(179).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(181).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(183).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(185).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(187).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(189).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(191).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(193).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(195).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(197).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(199).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(201).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(203).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(205).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(207).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(209).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(211).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(213).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(215).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(217).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(219).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(221).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(223).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(225).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(227).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(229).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(231).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(233).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(235).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(237).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(239).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(241).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(243).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(245).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(247).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(249).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(251).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(253).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(255).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(257).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(259).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(261).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(263).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(265).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(267).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(269).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(271).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(273).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(275).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(277).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(279).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(281).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(283).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(285).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(287).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(289).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(291).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(293).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(295).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(297).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(299).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(301).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(303).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(305).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(307).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(309).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(311).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(313).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(315).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(317).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(319).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(321).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(323).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(325).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(327).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(329).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(331).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(333).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(335).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(337).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(339).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(341).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(343).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(345).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(347).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(349).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(351).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(353).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(355).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(357).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(359).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(361).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(363).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(365).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(367).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(369).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(371).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(373).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(375).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(377).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(379).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(381).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(383).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(385).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(387).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(389).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(391).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(393).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(395).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(397).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(399).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(401).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(403).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(405).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(407).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(409).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(411).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(413).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(415).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(417).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(419).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(421).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(423).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(425).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(427).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(429).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(431).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(433).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(435).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(437).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(439).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(441).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(443).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(445).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(447).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(449).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(451).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(453).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(455).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(457).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(459).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(461).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(463).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(465).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(467).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(469).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(471).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(473).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(475).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(477).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(479).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(481).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(483).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(485).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(487).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(489).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(491).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(493).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(495).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(497).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(499).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(501).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(503).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(505).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(507).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(509).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(511).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(513).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(515).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(517).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(519).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(521).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(523).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(525).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(527).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(529).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(531).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(533).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(535).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(537).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(539).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(541).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(543).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(545).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(547).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(549).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(551).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(553).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(555).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(557).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(559).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(561).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(563).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(565).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(567).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(569).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(571).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(573).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(575).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(577).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(579).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(581).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(583).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(585).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(587).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(589).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(591).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(593).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(595).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(597).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(599).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(601).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(603).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(605).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(607).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(609).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(611).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(613).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(615).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(617).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(619).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(621).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(623).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(625).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(627).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(629).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(631).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(633).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(635).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(637).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(639).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(641).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(643).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(645).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(647).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(649).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(651).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(653).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(655).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(657).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(659).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(661).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(663).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(665).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(667).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(669).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(671).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(673).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(675).rotate_left(22) ^ b);
    a = black_box(a.wrapping_mul(677).rotate_left(23) ^ b);
    a = black_box(a.wrapping_mul(679).rotate_left(24) ^ b);
    a = black_box(a.wrapping_mul(681).rotate_left(25) ^ b);
    a = black_box(a.wrapping_mul(683).rotate_left(26) ^ b);
    a = black_box(a.wrapping_mul(685).rotate_left(27) ^ b);
    a = black_box(a.wrapping_mul(687).rotate_left(28) ^ b);
    a = black_box(a.wrapping_mul(689).rotate_left(29) ^ b);
    a = black_box(a.wrapping_mul(691).rotate_left(30) ^ b);
    a = black_box(a.wrapping_mul(693).rotate_left(31) ^ b);
    a = black_box(a.wrapping_mul(695).rotate_left(32) ^ b);
    a = black_box(a.wrapping_mul(697).rotate_left(33) ^ b);
    a = black_box(a.wrapping_mul(699).rotate_left(34) ^ b);
    a = black_box(a.wrapping_mul(701).rotate_left(35) ^ b);
    a = black_box(a.wrapping_mul(703).rotate_left(36) ^ b);
    a = black_box(a.wrapping_mul(705).rotate_left(37) ^ b);
    a = black_box(a.wrapping_mul(707).rotate_left(38) ^ b);
    a = black_box(a.wrapping_mul(709).rotate_left(39) ^ b);
    a = black_box(a.wrapping_mul(711).rotate_left(40) ^ b);
    a = black_box(a.wrapping_mul(713).rotate_left(41) ^ b);
    a = black_box(a.wrapping_mul(715).rotate_left(42) ^ b);
    a = black_box(a.wrapping_mul(717).rotate_left(43) ^ b);
    a = black_box(a.wrapping_mul(719).rotate_left(44) ^ b);
    a = black_box(a.wrapping_mul(721).rotate_left(45) ^ b);
    a = black_box(a.wrapping_mul(723).rotate_left(46) ^ b);
    a = black_box(a.wrapping_mul(725).rotate_left(47) ^ b);
    a = black_box(a.wrapping_mul(727).rotate_left(48) ^ b);
    a = black_box(a.wrapping_mul(729).rotate_left(49) ^ b);
    a = black_box(a.wrapping_mul(731).rotate_left(50) ^ b);
    a = black_box(a.wrapping_mul(733).rotate_left(51) ^ b);
    a = black_box(a.wrapping_mul(735).rotate_left(52) ^ b);
    a = black_box(a.wrapping_mul(737).rotate_left(53) ^ b);
    a = black_box(a.wrapping_mul(739).rotate_left(54) ^ b);
    a = black_box(a.wrapping_mul(741).rotate_left(55) ^ b);
    a = black_box(a.wrapping_mul(743).rotate_left(56) ^ b);
    a = black_box(a.wrapping_mul(745).rotate_left(57) ^ b);
    a = black_box(a.wrapping_mul(747).rotate_left(58) ^ b);
    a = black_box(a.wrapping_mul(749).rotate_left(59) ^ b);
    a = black_box(a.wrapping_mul(751).rotate_left(60) ^ b);
    a = black_box(a.wrapping_mul(753).rotate_left(61) ^ b);
    a = black_box(a.wrapping_mul(755).rotate_left(62) ^ b);
    a = black_box(a.wrapping_mul(757).rotate_left(63) ^ b);
    a = black_box(a.wrapping_mul(759).rotate_left(1) ^ b);
    a = black_box(a.wrapping_mul(761).rotate_left(2) ^ b);
    a = black_box(a.wrapping_mul(763).rotate_left(3) ^ b);
    a = black_box(a.wrapping_mul(765).rotate_left(4) ^ b);
    a = black_box(a.wrapping_mul(767).rotate_left(5) ^ b);
    a = black_box(a.wrapping_mul(769).rotate_left(6) ^ b);
    a = black_box(a.wrapping_mul(771).rotate_left(7) ^ b);
    a = black_box(a.wrapping_mul(773).rotate_left(8) ^ b);
    a = black_box(a.wrapping_mul(775).rotate_left(9) ^ b);
    a = black_box(a.wrapping_mul(777).rotate_left(10) ^ b);
    a = black_box(a.wrapping_mul(779).rotate_left(11) ^ b);
    a = black_box(a.wrapping_mul(781).rotate_left(12) ^ b);
    a = black_box(a.wrapping_mul(783).rotate_left(13) ^ b);
    a = black_box(a.wrapping_mul(785).rotate_left(14) ^ b);
    a = black_box(a.wrapping_mul(787).rotate_left(15) ^ b);
    a = black_box(a.wrapping_mul(789).rotate_left(16) ^ b);
    a = black_box(a.wrapping_mul(791).rotate_left(17) ^ b);
    a = black_box(a.wrapping_mul(793).rotate_left(18) ^ b);
    a = black_box(a.wrapping_mul(795).rotate_left(19) ^ b);
    a = black_box(a.wrapping_mul(797).rotate_left(20) ^ b);
    a = black_box(a.wrapping_mul(799).rotate_left(21) ^ b);
    a = black_box(a.wrapping_mul(801).rotate_left(22) ^ b);
    a
}
