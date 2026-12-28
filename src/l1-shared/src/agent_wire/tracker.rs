//! AgentTracker on node #115. The five maps are sequences of pairs, including
//! when the outer record and its agent records are encoded as named maps.
//! See RE-001-i3914-agent-wire-copies-115/tracker.py.

use super::{
    encode_hex_address, finish_json_object, serialize_extra_agent_msgpack_into,
    serialize_extra_agent_pretty_json_into, serialize_main_agent_msgpack_into,
    serialize_main_agent_pretty_json_into, write_json_key, write_msgpack_str, AgentWireError,
    MsgPackStructMode, PrettyJsonState,
};
use crate::{agent_tracker::AgentTracker, Address};

/// Pretty JSON with the two-space indent, as at 0x3be9d50 and 0x4d6f9c0.
pub fn serialize_agent_tracker_pretty_json(tracker: &AgentTracker) -> String {
    let mut writer = Writer::default();
    writer.record(tracker).expect("fixed tracker nesting depth");
    String::from_utf8(writer.out).expect("tracker JSON contains valid UTF-8")
}

/// MessagePack snapshot as at 0x2897160 and 0x4d6fce0. The mode applies
/// recursively to MainAgent and ExtraAgent. All five fields are present.
pub fn serialize_agent_tracker_msgpack(
    tracker: &AgentTracker,
    mode: MsgPackStructMode,
) -> Result<Vec<u8>, AgentWireError> {
    let mut writer = Writer {
        pack: Some(mode),
        ..Writer::default()
    };
    writer.record(tracker)?;
    Ok(writer.out)
}

#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    pack: Option<MsgPackStructMode>,
    json: PrettyJsonState<'static>,
}

impl Writer {
    fn record(&mut self, tracker: &AgentTracker) -> Result<(), AgentWireError> {
        match self.pack {
            Some(MsgPackStructMode::Array) => self.out.push(0x95),
            Some(MsgPackStructMode::Map) => self.out.push(0x85),
            None => self.json.begin_json_object(&mut self.out)?,
        }
        self.field(
            b"user_to_main_agent",
            &tracker.user_to_main_agent,
            |w, agent| match w.pack {
                Some(mode) => serialize_main_agent_msgpack_into(agent, mode, &mut w.out),
                None => serialize_main_agent_pretty_json_into(agent, &mut w.json, &mut w.out),
            },
        )?;
        self.field(
            b"user_to_extra_agents",
            &tracker.user_to_extra_agents,
            |w, agents| {
                w.sequence(agents.iter(), |w, agent| match w.pack {
                    Some(mode) => serialize_extra_agent_msgpack_into(agent, mode, &mut w.out),
                    None => serialize_extra_agent_pretty_json_into(agent, &mut w.json, &mut w.out),
                })
            },
        )?;
        self.field(b"agent_to_user", &tracker.agent_to_user, Self::address)?;
        self.field(b"address_to_nonce_set", &tracker.nonces, |w, nonces| {
            w.sequence(nonces.iter(), |w, &nonce| {
                w.nonce(nonce);
                Ok(())
            })
        })?;
        self.field(
            b"user_to_pending_agent_removals",
            &tracker.pending,
            |w, removals| {
                w.sequence(removals.iter(), |w, item| {
                    w.pair(&item.agent, |w| {
                        let mut ts = Vec::with_capacity(32);
                        item.remove_at.format_iso8601(&mut ts);
                        w.text(&ts)
                    })
                })
            },
        )?;
        if self.pack.is_none() {
            finish_json_object(&mut self.out, &mut self.json);
        }
        Ok(())
    }

    fn field<V>(
        &mut self,
        name: &[u8],
        rows: &[(Address, V)],
        value: impl Fn(&mut Self, &V) -> Result<(), AgentWireError>,
    ) -> Result<(), AgentWireError> {
        match self.pack {
            Some(MsgPackStructMode::Map) => write_msgpack_str(&mut self.out, name)?,
            Some(MsgPackStructMode::Array) => {}
            None => {
                let mut first = !self.json.has_value;
                write_json_key(&mut self.out, &self.json, &mut first, name);
            }
        }
        self.sequence(rows.iter(), |w, (key, v)| w.pair(key, |w| value(w, v)))?;
        self.json.has_value = true;
        Ok(())
    }

    fn pair(
        &mut self,
        key: &Address,
        value: impl FnOnce(&mut Self) -> Result<(), AgentWireError>,
    ) -> Result<(), AgentWireError> {
        self.begin(2)?;
        self.item(0);
        self.address(key)?;
        self.item(1);
        value(self)?;
        self.end(2);
        Ok(())
    }

    fn sequence<I: ExactSizeIterator>(
        &mut self,
        items: I,
        encode: impl Fn(&mut Self, I::Item) -> Result<(), AgentWireError>,
    ) -> Result<(), AgentWireError> {
        let n = items.len();
        self.begin(n)?;
        for (index, item) in items.enumerate() {
            self.item(index);
            encode(self, item)?;
        }
        self.end(n);
        Ok(())
    }

    fn begin(&mut self, count: usize) -> Result<(), AgentWireError> {
        if self.pack.is_none() {
            self.json.current_indent += 1;
            self.out.push(b'[');
        } else {
            match count {
                0..=15 => self.out.push(0x90 | count as u8),
                16..=65535 => {
                    self.out.push(0xdc);
                    self.out.extend_from_slice(&(count as u16).to_be_bytes());
                }
                _ => {
                    let size =
                        u32::try_from(count).map_err(|_| AgentWireError::SequenceTooLong(count))?;
                    self.out.push(0xdd);
                    self.out.extend_from_slice(&size.to_be_bytes());
                }
            }
        }
        Ok(())
    }

    fn item(&mut self, index: usize) {
        if self.pack.is_none() {
            if index != 0 {
                self.out.push(b',');
            }
            self.out.push(b'\n');
            for _ in 0..self.json.current_indent {
                self.out.extend_from_slice(self.json.indent);
            }
        }
    }

    fn end(&mut self, len: usize) {
        if self.pack.is_none() {
            self.json.current_indent -= 1;
            if len != 0 {
                self.item(0);
            }
            self.out.push(b']');
        }
    }

    fn address(&mut self, value: &Address) -> Result<(), AgentWireError> {
        self.text(&encode_hex_address(value))
    }

    // Address and date strings use only ASCII characters that need no escaping.
    fn text(&mut self, value: &[u8]) -> Result<(), AgentWireError> {
        if self.pack.is_some() {
            write_msgpack_str(&mut self.out, value)?;
        } else {
            self.out.push(b'"');
            self.out.extend_from_slice(value);
            self.out.push(b'"');
        }
        Ok(())
    }

    fn nonce(&mut self, value: u64) {
        if self.pack.is_none() {
            self.out.extend_from_slice(value.to_string().as_bytes());
        } else if value < 128 {
            self.out.push(value as u8);
        } else {
            let (header, width) = match value {
                128..=255 => (0xcc, 1),
                256..=65535 => (0xcd, 2),
                65536..=0xffff_ffff => (0xce, 4),
                _ => (0xcf, 8),
            };
            self.out.push(header);
            self.out
                .extend_from_slice(&value.to_be_bytes()[8 - width..]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_headers_match_both_node_115_length_writers() {
        const LENGTHS: &str = include_str!("../../../../research/work-items/RE-001-i3914-agent-wire-copies-115/tracker-lengths.tsv");
        let mut writer = Writer {
            pack: Some(MsgPackStructMode::Array),
            ..Writer::default()
        };
        assert_eq!(LENGTHS.lines().count(), 7);
        for line in LENGTHS.lines().skip(1) {
            let (count, expected) = line.split_once('\t').unwrap();
            writer.begin(count.parse().unwrap()).unwrap();
            let header: String = writer.out.drain(..).map(|b| format!("{b:02x}")).collect();
            assert_eq!(header, expected, "count {count}");
        }
        if let Some(overflow) = (u32::MAX as usize).checked_add(1) {
            assert_eq!(
                writer.begin(overflow),
                Err(AgentWireError::SequenceTooLong(overflow))
            );
            assert!(writer.out.is_empty());
        }
    }
}
