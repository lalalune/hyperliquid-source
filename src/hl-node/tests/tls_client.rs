#![forbid(unsafe_code)]

use hl_node::tls_client::{ParsedHttpsUrl, TlsClientError, parse_https_url};

#[test]
fn parse_https_url_accepts_valid_endpoints_and_rejects_invalid() {
    assert_eq!(
        parse_https_url("https://api.hyperliquid.xyz/info").unwrap(),
        ParsedHttpsUrl {
            host: "api.hyperliquid.xyz".to_string(),
            port: 443,
            path_and_query: "/info".to_string(),
        }
    );
    assert_eq!(
        parse_https_url("https://[::1]:8443/evm?v=1").unwrap(),
        ParsedHttpsUrl {
            host: "::1".to_string(),
            port: 8443,
            path_and_query: "/evm?v=1".to_string(),
        }
    );
    assert!(matches!(
        parse_https_url("http://api.hyperliquid.xyz/info"),
        Err(TlsClientError::InvalidUrl(_))
    ));
    assert!(matches!(
        parse_https_url("https://api.hyperliquid.xyz/info\r\nX-Injected: 1"),
        Err(TlsClientError::InvalidUrl(_))
    ));
    assert!(matches!(
        parse_https_url("https://api.hyperliquid.xyz:0/info"),
        Err(TlsClientError::InvalidUrl(_))
    ));
}

#[test]
fn parse_https_url_query_without_path_and_fragment() {
    // A query with no path targets `/`; the query is not part of the host.
    assert_eq!(
        parse_https_url("https://api.hyperliquid.xyz?x=1").unwrap(),
        ParsedHttpsUrl {
            host: "api.hyperliquid.xyz".to_string(),
            port: 443,
            path_and_query: "/?x=1".to_string(),
        }
    );
    assert_eq!(
        parse_https_url("https://[::1]:8443?x=1").unwrap(),
        ParsedHttpsUrl {
            host: "::1".to_string(),
            port: 8443,
            path_and_query: "/?x=1".to_string(),
        }
    );
    // A fragment is client-side only and is never sent to the server.
    assert_eq!(
        parse_https_url("https://api.hyperliquid.xyz/info?x=1#section").unwrap(),
        ParsedHttpsUrl {
            host: "api.hyperliquid.xyz".to_string(),
            port: 443,
            path_and_query: "/info?x=1".to_string(),
        }
    );
    assert_eq!(
        parse_https_url("https://api.hyperliquid.xyz#section").unwrap(),
        ParsedHttpsUrl {
            host: "api.hyperliquid.xyz".to_string(),
            port: 443,
            path_and_query: "/".to_string(),
        }
    );
}

#[cfg(target_os = "linux")]
mod linux_tls_tests {
    use hl_node::tls_client::{
        HttpsConnectorConfig, OutgoingTlsConnector, TlsClientError, init_default_connector,
    };
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn default_openssl_native_tls_connector_initializes_offline() {
        init_default_connector().expect("default OpenSSL connector must initialize offline");
        let _connector = OutgoingTlsConnector::new().expect("OutgoingTlsConnector::new");
    }

    #[test]
    fn corrupt_pem_and_der_certificates_fail_closed() {
        let bad_pem = HttpsConnectorConfig {
            extra_root_certs_pem: vec![b"not a pem certificate".to_vec()],
            ..Default::default()
        };
        assert!(matches!(
            OutgoingTlsConnector::from_config(&bad_pem),
            Err(TlsClientError::InvalidCertificate(_))
        ));

        let bad_der = HttpsConnectorConfig {
            extra_root_certs_der: vec![vec![0xde, 0xad, 0xbe, 0xef]],
            ..Default::default()
        };
        assert!(matches!(
            OutgoingTlsConnector::from_config(&bad_der),
            Err(TlsClientError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn loopback_non_tls_peer_fails_handshake_cleanly_via_openssl() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local_addr");
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                let _ = sock.shutdown().await;
            });

            let connector = OutgoingTlsConnector::new().expect("connector");
            let stream = TcpStream::connect(addr).await.expect("connect");
            let url = format!("https://localhost:{}/info", addr.port());
            let err = connector
                .get_https_over_stream(&url, stream)
                .await
                .expect_err("non-TLS loopback peer must fail TLS handshake");
            assert!(
                matches!(err, TlsClientError::Handshake(_)),
                "unexpected error: {err}"
            );
            server.await.expect("server join");
        });
    }
}
