//! The optional peer refresh before the execution-state send at 0x4dfe6d0.
use super::{
    ComputedIps, ExecutionProjection, ExecutionPublication, NvExecutionPublisher,
    NvExecutionSnapshot, PeerIpSource, PeerRules,
};
use crate::connections::ReplaySchedule;
use chrono::{NaiveDateTime, TimeDelta};
use net_utils::rw_lock::{ProfiledRwLock, ReadSite};
use node115_base::l1_map::L1Map;
use node115_nested_certificate_decision::sigmap::Address;
use std::net::Ipv4Addr;

/// The reload callback runs inside the firewall writer. It can decline a
/// replacement, including on a failed load. Reporting runs outside the lock.
pub trait PeerRefreshIo {
    fn now(&mut self) -> NaiveDateTime;
    fn maybe_reload(&mut self, allowed: &mut L1Map<Ipv4Addr, bool>);
    fn missing(&mut self, entries: Vec<(Address, Ipv4Addr)>);
}

pub struct PeerRefresh<'a> {
    pub publisher: NvExecutionPublisher,
    last_check: Option<NaiveDateTime>,
    view: &'a ProfiledRwLock<ComputedIps>,
    firewall: &'a ProfiledRwLock<L1Map<Ipv4Addr, bool>>,
    pairs: &'a [(Ipv4Addr, Ipv4Addr)],
}

impl<'a> PeerRefresh<'a> {
    /// Attach the two shared locks to this execution publisher. The
    /// constructor at 0x4dfe550 clears the outer timer independently.
    pub fn new(
        publisher: NvExecutionPublisher,
        view: &'a ProfiledRwLock<ComputedIps>,
        firewall: &'a ProfiledRwLock<L1Map<Ipv4Addr, bool>>,
        pairs: &'a [(Ipv4Addr, Ipv4Addr)],
    ) -> Self {
        Self {
            publisher,
            last_check: None,
            view,
            firewall,
            pairs,
        }
    }

    fn tick(&mut self, now: NaiveDateTime) -> bool {
        if let Some(last) = self.last_check {
            let deadline = last.checked_add_signed(TimeDelta::seconds(30));
            if now <= deadline.unwrap_or(NaiveDateTime::MAX) {
                return false;
            }
        }
        self.last_check = Some(now);
        true
    }

    /// Only a local validator enters the refresh. It always rebuilds and
    /// compares the candidate, including between firewall checks. A closed
    /// receiver leaves the new peer view and timer in place.
    pub fn publish(
        &mut self,
        state: NvExecutionSnapshot<'_>,
        fields: ExecutionProjection<'_>,
        schedule: &mut ReplaySchedule,
        source: PeerIpSource<'_>,
        io: &mut impl PeerRefreshIo,
        send: impl FnOnce(ExecutionPublication) -> bool,
    ) -> bool {
        if fields.local.is_some() {
            let due = self.tick(io.now());
            if due {
                self.firewall.compute_write(|rules| io.maybe_reload(rules));
            }
            let pairs = self.pairs;
            let mut next = fields.build_ips(source, pairs);
            let missing = next.filter_with(fields.home.chain, due, |ip| {
                let site = ReadSite::Named("firewall_filtered_check_is_blocked");
                self.firewall
                    .compute_read(site, |allowed| PeerRules { allowed, pairs }.decision(ip))
            });
            if let Some(entries) = missing {
                io.missing(entries);
            }
            // The read guard has been released by 0x4dfe893. There is no
            // second comparison under the write lock at 0x4fca874.
            let changed = self
                .view
                .compute_read(ReadSite::Named("check_computed_ips"), |old| *old != next);
            if changed {
                self.view.compute_write(|old| *old = next);
            }
        }
        self.publisher
            .publish_message(state, fields, schedule, send)
    }
}
