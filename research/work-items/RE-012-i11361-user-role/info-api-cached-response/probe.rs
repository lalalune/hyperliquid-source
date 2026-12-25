use info_api::response::extended::UserRoleReply;
use info_api::role_cache::{CachedRole, CalendarTime, RoleCache};
use info_api::user_role::{fresh_role, RoleState};
use std::{
    future::{poll_fn, ready, Future},
    task::{Context, Poll, Waker},
};
type Key = [u8; 20];
struct View(u8);
impl RoleState for View {
    fn agent_owner(&self, _: &Key) -> Option<Key> {
        (self.0 & 1 != 0).then(|| std::array::from_fn(|i| 240 - i as u8))
    }
    fn contains_vault(&self, _: &Key) -> bool {
        self.0 & 2 != 0
    }
    fn sub_account_master(&self, _: &Key) -> Option<Key> {
        (self.0 & 4 != 0).then(|| std::array::from_fn(|i| 99 + i as u8))
    }
    fn contains_user(&self, _: &Key) -> bool {
        self.0 & 8 != 0
    }
}

fn main() {
    let now = CalendarTime {
        date: 0x14,
        second_of_day: 3600,
        nanosecond: 0,
    };
    let key: Key = std::array::from_fn(|i| i as u8);
    let cache = RoleCache::new(1.try_into().unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    for mask in 0..16 {
        let mut role = [0xa5; 21];
        role[0] = 3;
        let old = CachedRole {
            role,
            count: 60,
            time: now,
        }
        .record();
        cache.put(key, old);
        let mut waited = false;
        let mut request =
            std::pin::pin!(cache.user_role_response(key, now, |k| poll_fn(move |_| {
                assert_eq!(k, key);
                if std::mem::replace(&mut waited, true) {
                    Poll::Ready(fresh_role(&View(mask), &k))
                } else {
                    Poll::Pending
                }
            })));
        assert!(request.as_mut().poll(&mut cx).is_pending());
        assert_eq!(cache.peek(key), Some(old));
        let Poll::Ready(Some(reply)) = request.as_mut().poll(&mut cx) else {
            panic!()
        };
        let mut stored = cache.peek(key).unwrap();
        assert_eq!(&stored[..8], &61u64.to_le_bytes());
        println!(
            "{mask} ready {} {} {}",
            stored[20], reply.status, reply.body
        );
        if matches!(stored[20], 0 | 1 | 3) {
            stored[21..].fill(0xa5);
            cache.put(key, stored);
        }
        for delta in [119, 120] {
            let clock = CalendarTime {
                second_of_day: 3600 + delta,
                ..now
            };
            let mut hit = std::pin::pin!(cache.user_role_response(key, clock, |_| {
                assert_eq!(delta, 120);
                ready(UserRoleReply::Missing)
            }));
            let Poll::Ready(Some(reply)) = hit.as_mut().poll(&mut cx) else {
                panic!()
            };
            let row = cache.peek(key).unwrap();
            if delta == 119 {
                assert_eq!(row, stored);
            } else {
                assert_eq!(&row[..8], &62u64.to_le_bytes());
            }
            println!("{mask} {delta} {} {} {}", row[20], reply.status, reply.body);
        }
    }
    for tag in [5, 6, 255] {
        cache.put(
            key,
            CachedRole {
                role: [tag; 21],
                count: 61,
                time: now,
            }
            .record(),
        );
        let mut request = std::pin::pin!(cache.user_role_response(key, now, |_| {
            assert_eq!(tag, 5);
            ready(UserRoleReply::User)
        }));
        let Poll::Ready(reply) = request.as_mut().poll(&mut cx) else {
            panic!()
        };
        assert_eq!(
            reply.map(|r| r.body),
            (tag == 5).then(|| UserRoleReply::User.to_json())
        );
    }
}
