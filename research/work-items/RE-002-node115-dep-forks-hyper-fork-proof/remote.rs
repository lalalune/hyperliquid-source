use std::{net::SocketAddr, time::Duration, vec::IntoIter};

#[allow(dead_code)]
pub struct Remote {
    name: String,
    addresses: IntoIter<SocketAddr>,
    timeout: Option<Duration>,
    selected: Option<SocketAddr>,
}

#[inline(never)]
pub fn remote(
    name: String,
    addresses: IntoIter<SocketAddr>,
    timeout: Option<Duration>,
    selected: Option<SocketAddr>,
) -> Remote {
    let timeout = timeout.map(|budget| budget / addresses.len() as u32);
    Remote {
        name,
        addresses,
        timeout,
        selected,
    }
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use std::hint::black_box;
    black_box(remote(
        black_box(String::new()),
        black_box(Vec::new().into_iter()),
        black_box(None),
        black_box(None),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_keeps_original_divisor() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 80));
        let mut list = vec![addr; 4].into_iter();
        list.next();
        let result = remote(String::new(), list, Some(Duration::new(7, 2)), Some(addr));
        assert_eq!(result.timeout, Some(Duration::new(2, 333_333_334)));
        assert_eq!(result.selected, Some(addr));
        assert_eq!(result.addresses.len(), 3);
    }

    #[test]
    fn absent_budget_skips_empty_division() {
        let result = remote(String::new(), Vec::new().into_iter(), None, None);
        assert_eq!(result.timeout, None);
    }

    #[test]
    #[should_panic(expected = "divide by zero error when dividing duration by scalar")]
    fn override_does_not_bypass_empty_division() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 80));
        remote(
            String::new(),
            Vec::new().into_iter(),
            Some(Duration::ZERO),
            Some(addr),
        );
    }
}
