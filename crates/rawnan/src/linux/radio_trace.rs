//! Shared by the two Linux capture hosts after packet-rate filtering.
use mesh::local_trace::{LogEntry, global_buffer};
use serde_json::Value;

pub(super) fn retain(key: &str, source: &str, data: impl FnOnce() -> Value) {
    if !tracing::event_enabled!(target: "dmesh.event", tracing::Level::INFO) {
        return;
    }
    if let Some(buffer) = global_buffer() {
        buffer.push(entry(key, source, data()));
    }
}

fn entry(key: &str, source: &str, data: Value) -> LogEntry {
    // The tracing visitor only accepts scalar fields. Insert the payload
    // directly so local subscribers can traverse it without parsing text.
    let mut fields = serde_json::Map::new();
    fields.insert("event_type".into(), key.into());
    fields.insert("source".into(), source.into());
    fields.insert("trace_prechecked".into(), true.into());
    fields.insert("data".into(), data);
    LogEntry {
        timestamp: chrono::Utc::now().to_rfc3339(),
        level: "info".into(),
        target: "dmesh.event".into(),
        message: "event".into(),
        fields: Some(Value::Object(fields)),
        seq: 0,
        uptime_ms: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscribers_and_history_receive_structured_data() {
        let buffer = mesh::local_trace::LogBuffer::new(2);
        let mut rx = buffer.subscribe();
        let data = serde_json::json!({"peers":[{"rssi":-53,"active":true}],"label":"[1,2]"});
        buffer.push(entry("wifi.raw.rx", "radio", data.clone()));
        let live = rx.try_recv().unwrap().fields.unwrap();
        assert_eq!(live["data"]["peers"][0]["rssi"], -53);
        assert_eq!(live["data"], data);
        assert_eq!(buffer.get_all()[0].fields.as_ref(), Some(&live));
    }
}
