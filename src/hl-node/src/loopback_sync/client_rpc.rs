//! Accepted gossip RPC connections, node #115. One bounded request frame
//! and one reply. Admission and the snapshot used for dispatch belong to
//! the caller. The two local block stores have different success encoders.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use net_utils::GossipRpcRequest;
use net_utils::tcp::{prepare_write, read_frame};
use node_runtime::gossip_rpc::REQUEST_LIMIT;
use node115_gossip_rpc_request::{Request, decode_prefix};

pub(super) fn serve(
    stream: TcpStream,
    bind_port: u16,
    read_timeout: Duration,
    respond: impl FnOnce(GossipRpcRequest) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    use net_utils::tcp::DEFAULT_WRITE_TIMEOUT_SECS;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| e.to_string())?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs_f64(DEFAULT_WRITE_TIMEOUT_SECS)));
    exchange(&mut &stream, &mut &stream, bind_port, respond)
}

fn exchange(
    reader: &mut impl Read,
    writer: &mut impl Write,
    bind_port: u16,
    respond: impl FnOnce(GossipRpcRequest) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    // 0x5a60f4d and 0x5aac6a0. The frame bounds and the logical scalar
    // charges are independent. A decoded prefix consumes this one frame.
    let (body, _) = read_frame(reader, REQUEST_LIMIT, REQUEST_LIMIT).map_err(|e| e.to_string())?;
    let request = decode_prefix(&body, Some(REQUEST_LIMIT), 0)
        .result
        .map_err(|e| format!("gossip request decode failed: {e:?}"))?;
    // The decoded values own no slices. Release the entire backing frame
    // before dispatch, including any suffix (0x5a614ab -> 0x5a61539).
    drop(body);
    let reply = respond(match request {
        Request::Variant0 { first, second } => GossipRpcRequest::ClientBlocks {
            start_height: first,
            end_height: second,
        },
        Request::Variant1 => GossipRpcRequest::Peers,
        Request::Variant2 => GossipRpcRequest::Status,
    })?;

    // 0x5a60312 -> 0x4784da7. An accepted stream uses the requested local
    // port for the LZ4 exclusions at 0x5ab6d21, even if the remote port is
    // 3998 or 3999. Preserve socket write errors including Interrupted.
    let (sender, _) = prepare_write(&reply, bind_port).map_err(|e| e.to_string())?;
    sender.write_socket(writer).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
