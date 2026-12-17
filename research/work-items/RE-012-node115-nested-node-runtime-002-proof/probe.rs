// Offline child probe. The two outer u32 tags are already decoded by gossip_rpc.
use node115_client_block_success::decode_payload_prefix_metered as decode;

fn main() {
    for rows in [0, 1] {
        let mut payload = vec![rows];
        payload.resize(1 + usize::from(rows) * 73, 0);
        let exact = decode(&payload, Some(1000), 8);
        assert_eq!(exact.result.as_ref().unwrap().len(), usize::from(rows));
        assert!(exact.remaining.is_empty());
        let mut extended = payload.clone();
        extended.extend_from_slice(&[255, 254, 253]);
        let tail = decode(&extended, Some(exact.charged), 8);
        assert_eq!(tail.result, exact.result);
        assert_eq!(tail.remaining, &[255, 254, 253]);
        assert_eq!(tail.charged, exact.charged);
        let short = decode(&payload[..payload.len() - 1], Some(1000), 8);
        assert!(short.result.is_err());
        let low = decode(&extended, Some(exact.charged - 1), 8);
        assert!(low.result.is_err());
        println!(
            "rows={rows} frame_prefix={} suffix={} charge={} truncated={:?} low={:?}",
            2 + payload.len(),
            tail.remaining.len(),
            tail.charged,
            short.result.unwrap_err(),
            low.result.unwrap_err()
        );
    }
}
