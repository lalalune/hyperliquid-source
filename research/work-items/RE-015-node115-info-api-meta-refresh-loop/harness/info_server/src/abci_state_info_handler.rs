#![forbid(unsafe_code)]
//! Model of the meta refresh loop polled at 0x2a6a7e0 (node 115).
use myinner::{sleep_seconds, Api, Compute, Meta};
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;

async fn outcome_meta(api: &Arc<Api>) -> Meta {
    api.compute("outcome_meta_compute").await
}

pub fn run() {
    let state = Arc::new(State { pad: [0; 441], slot: Slot { pad: [0; 38], id: LockId { token: 1 }, value: Default::default() } });
    let api = Arc::new(Api { words: [0; 4] });
    black_box(meta_loop(black_box(state), black_box(api.clone())));
    black_box(Box::pin(second(api)) as Pin<Box<dyn Future<Output = u64> + Send>>);
}

async fn second(api: Arc<Api>) -> u64 {
    let m = outcome_meta(&api).await;
    sleep_seconds(1.0).await;
    let n = outcome_meta(&api).await;
    sleep_seconds(2.0).await;
    black_box(&m);
    m.d.0 + n.d.0
}
// Padding: the store call in meta_loop must sit on line 838, as in the node Location.
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
use std::panic::Location;
use std::sync::Mutex;

pub struct LockId {
    pub token: u64,
}

pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

#[repr(C)]
pub struct Slot<T> {
    pub pad: [u64; 38],
    pub id: LockId,
    pub value: Mutex<Option<Arc<T>>>,
}

#[repr(C)]
pub struct State {
    pub pad: [u64; 441],
    pub slot: Slot<Meta>,
}

use scopemod::scope;

impl<T> Slot<T> {
    #[track_caller]
    pub fn store(&self, next: Arc<T>) {
        let loc = Location::caller();
        let site = CodeLocation { fln: loc.file(), line: loc.line() };
        let site = &site;
        scope(
            &self.id,
            move || {
                let (slot, next, site) = black_box((self, next, site));
                let old = slot.value.lock().unwrap().replace(next);
                black_box(site);
                drop(old);
            },
            false,
        )
    }
}

// Stand-in for the lock scope at 0x29db050, which is not compared here. Its body only
// needs to be too large to inline, so the call stays direct and keeps all four arguments.
mod scopemod {
use super::LockId;
use std::hint::black_box;
use std::panic::Location;
#[track_caller]
pub fn scope<R>(id: &LockId, run: impl FnOnce() -> R, allowed: bool) -> R {
    let mut acc = black_box((id.token, allowed, Location::caller())).0;
    acc = acc.wrapping_mul(black_box(3)).rotate_left(black_box(1)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(10)).rotate_left(black_box(2)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(17)).rotate_left(black_box(3)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(24)).rotate_left(black_box(4)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(31)).rotate_left(black_box(5)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(38)).rotate_left(black_box(6)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(45)).rotate_left(black_box(7)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(52)).rotate_left(black_box(8)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(59)).rotate_left(black_box(9)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(66)).rotate_left(black_box(10)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(73)).rotate_left(black_box(11)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(80)).rotate_left(black_box(12)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(87)).rotate_left(black_box(13)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(94)).rotate_left(black_box(14)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(101)).rotate_left(black_box(15)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(108)).rotate_left(black_box(16)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(115)).rotate_left(black_box(17)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(122)).rotate_left(black_box(18)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(129)).rotate_left(black_box(19)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(136)).rotate_left(black_box(20)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(143)).rotate_left(black_box(21)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(150)).rotate_left(black_box(22)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(157)).rotate_left(black_box(23)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(164)).rotate_left(black_box(24)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(171)).rotate_left(black_box(25)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(178)).rotate_left(black_box(26)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(185)).rotate_left(black_box(27)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(192)).rotate_left(black_box(28)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(199)).rotate_left(black_box(29)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(206)).rotate_left(black_box(30)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(213)).rotate_left(black_box(31)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(220)).rotate_left(black_box(1)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(227)).rotate_left(black_box(2)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(234)).rotate_left(black_box(3)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(241)).rotate_left(black_box(4)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(248)).rotate_left(black_box(5)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(255)).rotate_left(black_box(6)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(262)).rotate_left(black_box(7)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(269)).rotate_left(black_box(8)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(276)).rotate_left(black_box(9)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(283)).rotate_left(black_box(10)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(290)).rotate_left(black_box(11)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(297)).rotate_left(black_box(12)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(304)).rotate_left(black_box(13)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(311)).rotate_left(black_box(14)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(318)).rotate_left(black_box(15)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(325)).rotate_left(black_box(16)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(332)).rotate_left(black_box(17)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(339)).rotate_left(black_box(18)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(346)).rotate_left(black_box(19)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(353)).rotate_left(black_box(20)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(360)).rotate_left(black_box(21)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(367)).rotate_left(black_box(22)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(374)).rotate_left(black_box(23)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(381)).rotate_left(black_box(24)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(388)).rotate_left(black_box(25)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(395)).rotate_left(black_box(26)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(402)).rotate_left(black_box(27)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(409)).rotate_left(black_box(28)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(416)).rotate_left(black_box(29)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(423)).rotate_left(black_box(30)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(430)).rotate_left(black_box(31)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(437)).rotate_left(black_box(1)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(444)).rotate_left(black_box(2)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(451)).rotate_left(black_box(3)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(458)).rotate_left(black_box(4)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(465)).rotate_left(black_box(5)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(472)).rotate_left(black_box(6)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(479)).rotate_left(black_box(7)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(486)).rotate_left(black_box(8)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(493)).rotate_left(black_box(9)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(500)).rotate_left(black_box(10)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(507)).rotate_left(black_box(11)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(514)).rotate_left(black_box(12)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(521)).rotate_left(black_box(13)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(528)).rotate_left(black_box(14)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(535)).rotate_left(black_box(15)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(542)).rotate_left(black_box(16)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(549)).rotate_left(black_box(17)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(556)).rotate_left(black_box(18)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(563)).rotate_left(black_box(19)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(570)).rotate_left(black_box(20)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(577)).rotate_left(black_box(21)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(584)).rotate_left(black_box(22)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(591)).rotate_left(black_box(23)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(598)).rotate_left(black_box(24)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(605)).rotate_left(black_box(25)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(612)).rotate_left(black_box(26)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(619)).rotate_left(black_box(27)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(626)).rotate_left(black_box(28)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(633)).rotate_left(black_box(29)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(640)).rotate_left(black_box(30)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(647)).rotate_left(black_box(31)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(654)).rotate_left(black_box(1)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(661)).rotate_left(black_box(2)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(668)).rotate_left(black_box(3)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(675)).rotate_left(black_box(4)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(682)).rotate_left(black_box(5)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(689)).rotate_left(black_box(6)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(696)).rotate_left(black_box(7)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(703)).rotate_left(black_box(8)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(710)).rotate_left(black_box(9)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(717)).rotate_left(black_box(10)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(724)).rotate_left(black_box(11)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(731)).rotate_left(black_box(12)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(738)).rotate_left(black_box(13)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(745)).rotate_left(black_box(14)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(752)).rotate_left(black_box(15)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(759)).rotate_left(black_box(16)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(766)).rotate_left(black_box(17)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(773)).rotate_left(black_box(18)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(780)).rotate_left(black_box(19)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(787)).rotate_left(black_box(20)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(794)).rotate_left(black_box(21)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(801)).rotate_left(black_box(22)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(808)).rotate_left(black_box(23)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(815)).rotate_left(black_box(24)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(822)).rotate_left(black_box(25)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(829)).rotate_left(black_box(26)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(836)).rotate_left(black_box(27)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(843)).rotate_left(black_box(28)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(850)).rotate_left(black_box(29)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(857)).rotate_left(black_box(30)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(864)).rotate_left(black_box(31)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(871)).rotate_left(black_box(1)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(878)).rotate_left(black_box(2)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(885)).rotate_left(black_box(3)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(892)).rotate_left(black_box(4)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(899)).rotate_left(black_box(5)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(906)).rotate_left(black_box(6)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(913)).rotate_left(black_box(7)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(920)).rotate_left(black_box(8)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(927)).rotate_left(black_box(9)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(934)).rotate_left(black_box(10)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(941)).rotate_left(black_box(11)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(948)).rotate_left(black_box(12)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(955)).rotate_left(black_box(13)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(962)).rotate_left(black_box(14)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(969)).rotate_left(black_box(15)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(976)).rotate_left(black_box(16)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(983)).rotate_left(black_box(17)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(990)).rotate_left(black_box(18)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(997)).rotate_left(black_box(19)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1004)).rotate_left(black_box(20)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1011)).rotate_left(black_box(21)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1018)).rotate_left(black_box(22)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1025)).rotate_left(black_box(23)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1032)).rotate_left(black_box(24)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1039)).rotate_left(black_box(25)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1046)).rotate_left(black_box(26)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1053)).rotate_left(black_box(27)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1060)).rotate_left(black_box(28)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1067)).rotate_left(black_box(29)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1074)).rotate_left(black_box(30)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1081)).rotate_left(black_box(31)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1088)).rotate_left(black_box(1)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1095)).rotate_left(black_box(2)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1102)).rotate_left(black_box(3)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1109)).rotate_left(black_box(4)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1116)).rotate_left(black_box(5)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1123)).rotate_left(black_box(6)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1130)).rotate_left(black_box(7)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1137)).rotate_left(black_box(8)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1144)).rotate_left(black_box(9)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1151)).rotate_left(black_box(10)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1158)).rotate_left(black_box(11)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1165)).rotate_left(black_box(12)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1172)).rotate_left(black_box(13)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1179)).rotate_left(black_box(14)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1186)).rotate_left(black_box(15)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1193)).rotate_left(black_box(16)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1200)).rotate_left(black_box(17)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1207)).rotate_left(black_box(18)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1214)).rotate_left(black_box(19)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1221)).rotate_left(black_box(20)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1228)).rotate_left(black_box(21)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1235)).rotate_left(black_box(22)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1242)).rotate_left(black_box(23)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1249)).rotate_left(black_box(24)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1256)).rotate_left(black_box(25)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1263)).rotate_left(black_box(26)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1270)).rotate_left(black_box(27)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1277)).rotate_left(black_box(28)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1284)).rotate_left(black_box(29)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1291)).rotate_left(black_box(30)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1298)).rotate_left(black_box(31)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1305)).rotate_left(black_box(1)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1312)).rotate_left(black_box(2)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1319)).rotate_left(black_box(3)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1326)).rotate_left(black_box(4)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1333)).rotate_left(black_box(5)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1340)).rotate_left(black_box(6)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1347)).rotate_left(black_box(7)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1354)).rotate_left(black_box(8)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1361)).rotate_left(black_box(9)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1368)).rotate_left(black_box(10)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1375)).rotate_left(black_box(11)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1382)).rotate_left(black_box(12)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1389)).rotate_left(black_box(13)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1396)).rotate_left(black_box(14)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1403)).rotate_left(black_box(15)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1410)).rotate_left(black_box(16)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1417)).rotate_left(black_box(17)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1424)).rotate_left(black_box(18)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1431)).rotate_left(black_box(19)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1438)).rotate_left(black_box(20)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1445)).rotate_left(black_box(21)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1452)).rotate_left(black_box(22)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1459)).rotate_left(black_box(23)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1466)).rotate_left(black_box(24)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1473)).rotate_left(black_box(25)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1480)).rotate_left(black_box(26)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1487)).rotate_left(black_box(27)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1494)).rotate_left(black_box(28)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1501)).rotate_left(black_box(29)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1508)).rotate_left(black_box(30)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1515)).rotate_left(black_box(31)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1522)).rotate_left(black_box(1)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1529)).rotate_left(black_box(2)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1536)).rotate_left(black_box(3)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1543)).rotate_left(black_box(4)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1550)).rotate_left(black_box(5)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1557)).rotate_left(black_box(6)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1564)).rotate_left(black_box(7)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1571)).rotate_left(black_box(8)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1578)).rotate_left(black_box(9)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1585)).rotate_left(black_box(10)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1592)).rotate_left(black_box(11)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1599)).rotate_left(black_box(12)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1606)).rotate_left(black_box(13)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1613)).rotate_left(black_box(14)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1620)).rotate_left(black_box(15)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1627)).rotate_left(black_box(16)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1634)).rotate_left(black_box(17)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1641)).rotate_left(black_box(18)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1648)).rotate_left(black_box(19)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1655)).rotate_left(black_box(20)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1662)).rotate_left(black_box(21)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1669)).rotate_left(black_box(22)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1676)).rotate_left(black_box(23)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1683)).rotate_left(black_box(24)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1690)).rotate_left(black_box(25)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1697)).rotate_left(black_box(26)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1704)).rotate_left(black_box(27)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1711)).rotate_left(black_box(28)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1718)).rotate_left(black_box(29)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1725)).rotate_left(black_box(30)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1732)).rotate_left(black_box(31)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1739)).rotate_left(black_box(1)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1746)).rotate_left(black_box(2)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1753)).rotate_left(black_box(3)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1760)).rotate_left(black_box(4)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1767)).rotate_left(black_box(5)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1774)).rotate_left(black_box(6)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1781)).rotate_left(black_box(7)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1788)).rotate_left(black_box(8)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1795)).rotate_left(black_box(9)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1802)).rotate_left(black_box(10)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1809)).rotate_left(black_box(11)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1816)).rotate_left(black_box(12)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1823)).rotate_left(black_box(13)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1830)).rotate_left(black_box(14)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1837)).rotate_left(black_box(15)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1844)).rotate_left(black_box(16)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1851)).rotate_left(black_box(17)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1858)).rotate_left(black_box(18)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1865)).rotate_left(black_box(19)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1872)).rotate_left(black_box(20)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1879)).rotate_left(black_box(21)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(1886)).rotate_left(black_box(22)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(1893)).rotate_left(black_box(23)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(1900)).rotate_left(black_box(24)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(1907)).rotate_left(black_box(25)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(1914)).rotate_left(black_box(26)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(1921)).rotate_left(black_box(27)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(1928)).rotate_left(black_box(28)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(1935)).rotate_left(black_box(29)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(1942)).rotate_left(black_box(30)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(1949)).rotate_left(black_box(31)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(1956)).rotate_left(black_box(1)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(1963)).rotate_left(black_box(2)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(1970)).rotate_left(black_box(3)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(1977)).rotate_left(black_box(4)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(1984)).rotate_left(black_box(5)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(1991)).rotate_left(black_box(6)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(1998)).rotate_left(black_box(7)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2005)).rotate_left(black_box(8)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2012)).rotate_left(black_box(9)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2019)).rotate_left(black_box(10)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2026)).rotate_left(black_box(11)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2033)).rotate_left(black_box(12)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2040)).rotate_left(black_box(13)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2047)).rotate_left(black_box(14)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2054)).rotate_left(black_box(15)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2061)).rotate_left(black_box(16)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2068)).rotate_left(black_box(17)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2075)).rotate_left(black_box(18)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2082)).rotate_left(black_box(19)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2089)).rotate_left(black_box(20)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2096)).rotate_left(black_box(21)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2103)).rotate_left(black_box(22)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2110)).rotate_left(black_box(23)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2117)).rotate_left(black_box(24)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2124)).rotate_left(black_box(25)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2131)).rotate_left(black_box(26)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2138)).rotate_left(black_box(27)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2145)).rotate_left(black_box(28)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2152)).rotate_left(black_box(29)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2159)).rotate_left(black_box(30)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2166)).rotate_left(black_box(31)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2173)).rotate_left(black_box(1)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2180)).rotate_left(black_box(2)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2187)).rotate_left(black_box(3)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2194)).rotate_left(black_box(4)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2201)).rotate_left(black_box(5)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2208)).rotate_left(black_box(6)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2215)).rotate_left(black_box(7)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2222)).rotate_left(black_box(8)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2229)).rotate_left(black_box(9)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2236)).rotate_left(black_box(10)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2243)).rotate_left(black_box(11)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2250)).rotate_left(black_box(12)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2257)).rotate_left(black_box(13)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2264)).rotate_left(black_box(14)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2271)).rotate_left(black_box(15)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2278)).rotate_left(black_box(16)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2285)).rotate_left(black_box(17)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2292)).rotate_left(black_box(18)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2299)).rotate_left(black_box(19)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2306)).rotate_left(black_box(20)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2313)).rotate_left(black_box(21)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2320)).rotate_left(black_box(22)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2327)).rotate_left(black_box(23)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2334)).rotate_left(black_box(24)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2341)).rotate_left(black_box(25)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2348)).rotate_left(black_box(26)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2355)).rotate_left(black_box(27)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2362)).rotate_left(black_box(28)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2369)).rotate_left(black_box(29)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2376)).rotate_left(black_box(30)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2383)).rotate_left(black_box(31)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2390)).rotate_left(black_box(1)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2397)).rotate_left(black_box(2)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2404)).rotate_left(black_box(3)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2411)).rotate_left(black_box(4)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2418)).rotate_left(black_box(5)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2425)).rotate_left(black_box(6)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2432)).rotate_left(black_box(7)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2439)).rotate_left(black_box(8)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2446)).rotate_left(black_box(9)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2453)).rotate_left(black_box(10)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2460)).rotate_left(black_box(11)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2467)).rotate_left(black_box(12)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2474)).rotate_left(black_box(13)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2481)).rotate_left(black_box(14)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2488)).rotate_left(black_box(15)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2495)).rotate_left(black_box(16)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2502)).rotate_left(black_box(17)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2509)).rotate_left(black_box(18)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2516)).rotate_left(black_box(19)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2523)).rotate_left(black_box(20)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2530)).rotate_left(black_box(21)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2537)).rotate_left(black_box(22)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2544)).rotate_left(black_box(23)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2551)).rotate_left(black_box(24)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2558)).rotate_left(black_box(25)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2565)).rotate_left(black_box(26)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2572)).rotate_left(black_box(27)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2579)).rotate_left(black_box(28)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2586)).rotate_left(black_box(29)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2593)).rotate_left(black_box(30)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2600)).rotate_left(black_box(31)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2607)).rotate_left(black_box(1)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2614)).rotate_left(black_box(2)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2621)).rotate_left(black_box(3)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2628)).rotate_left(black_box(4)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2635)).rotate_left(black_box(5)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2642)).rotate_left(black_box(6)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2649)).rotate_left(black_box(7)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2656)).rotate_left(black_box(8)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2663)).rotate_left(black_box(9)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2670)).rotate_left(black_box(10)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2677)).rotate_left(black_box(11)) ^ black_box(acc >> 9);
    acc = acc.wrapping_mul(black_box(2684)).rotate_left(black_box(12)) ^ black_box(acc >> 10);
    acc = acc.wrapping_mul(black_box(2691)).rotate_left(black_box(13)) ^ black_box(acc >> 11);
    acc = acc.wrapping_mul(black_box(2698)).rotate_left(black_box(14)) ^ black_box(acc >> 12);
    acc = acc.wrapping_mul(black_box(2705)).rotate_left(black_box(15)) ^ black_box(acc >> 13);
    acc = acc.wrapping_mul(black_box(2712)).rotate_left(black_box(16)) ^ black_box(acc >> 14);
    acc = acc.wrapping_mul(black_box(2719)).rotate_left(black_box(17)) ^ black_box(acc >> 15);
    acc = acc.wrapping_mul(black_box(2726)).rotate_left(black_box(18)) ^ black_box(acc >> 16);
    acc = acc.wrapping_mul(black_box(2733)).rotate_left(black_box(19)) ^ black_box(acc >> 17);
    acc = acc.wrapping_mul(black_box(2740)).rotate_left(black_box(20)) ^ black_box(acc >> 1);
    acc = acc.wrapping_mul(black_box(2747)).rotate_left(black_box(21)) ^ black_box(acc >> 2);
    acc = acc.wrapping_mul(black_box(2754)).rotate_left(black_box(22)) ^ black_box(acc >> 3);
    acc = acc.wrapping_mul(black_box(2761)).rotate_left(black_box(23)) ^ black_box(acc >> 4);
    acc = acc.wrapping_mul(black_box(2768)).rotate_left(black_box(24)) ^ black_box(acc >> 5);
    acc = acc.wrapping_mul(black_box(2775)).rotate_left(black_box(25)) ^ black_box(acc >> 6);
    acc = acc.wrapping_mul(black_box(2782)).rotate_left(black_box(26)) ^ black_box(acc >> 7);
    acc = acc.wrapping_mul(black_box(2789)).rotate_left(black_box(27)) ^ black_box(acc >> 8);
    acc = acc.wrapping_mul(black_box(2796)).rotate_left(black_box(28)) ^ black_box(acc >> 9);
    black_box(acc);
    run()
}

}

impl Drop for State {
    fn drop(&mut self) {
        if black_box(self.pad[0] == 7) {
            panic!("state");
        }
    }
}
pub fn meta_loop(state: Arc<State>, api: Arc<Api>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        loop {
            sleep_seconds(10.0).await;
            state.slot.store(Arc::new(outcome_meta(&api).await));
        }
    })
}
