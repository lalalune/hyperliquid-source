// Appended only to a scratch copy of client/connect/http.rs for offline tests.
thread_local! {
    static TRIES: std::cell::RefCell<Vec<SocketAddr>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl HttpConnector {
    /// Exercise the real selector without reaching connect or DNS.
    pub fn inspect(&self, url: &str) -> Option<SocketAddr> {
        let input = dns::SocketAddrs::new(Vec::new());
        ConnectingTcp::new(url.to_owned(), input, &self.config)
            .preferred
            .override_addr
    }

    /// Poll the real remote code with connect() replaced at the socket boundary.
    pub fn attempts(&self, rows: Vec<SocketAddr>, selected: Option<SocketAddr>) -> Vec<SocketAddr> {
        let mut remote = ConnectingTcpRemote::new(
            "example.invalid".into(),
            dns::SocketAddrs::new(rows),
            None,
            selected,
        );
        let mut future = Box::pin(remote.connect(&self.config));
        let mut cx = task::Context::from_waker(task::Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        TRIES.with(|v| v.take())
    }

    /// Inspect both remote constructors before a socket attempt is made.
    pub fn dual_stack(&self, chosen: SocketAddr) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let input = dns::SocketAddrs::new(vec![
            "192.0.2.1:80".parse().unwrap(),
            "[2001:db8::1]:80".parse().unwrap(),
            "192.0.2.2:80".parse().unwrap(),
        ]);
        let tcp = ConnectingTcp::new("http://example.invalid/".into(), input, &self.config);
        let fallback = tcp.fallback.unwrap().remote;
        assert_eq!(tcp.preferred.override_addr, Some(chosen));
        assert_eq!(fallback.override_addr, Some(chosen));
        assert_eq!(tcp.preferred.connect_timeout, Some(Duration::from_secs(3)));
        assert_eq!(fallback.connect_timeout, Some(Duration::from_secs(6)));
    }
}
