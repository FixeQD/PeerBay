use proto::{ProtocolError, ProtocolErrorCode, ProtocolErrorScope};

#[test]
fn error_payload_serializes_stable_wire_fields() {
    let error = ProtocolError::new(
        ProtocolErrorCode::InvalidPayload,
        false,
        ProtocolErrorScope::Message,
        "corr-123",
    );

    let value = serde_json::to_value(&error).expect("protocol error should serialize");

    assert_eq!(value["code"], "invalid_payload");
    assert_eq!(value["retryable"], false);
    assert_eq!(value["scope"], "message");
    assert_eq!(value["correlation_id"], "corr-123");
}

#[test]
fn error_payload_roundtrips_all_structured_fields() {
    let original = ProtocolError::new(
        ProtocolErrorCode::PeerUnavailable,
        true,
        ProtocolErrorScope::Session,
        "session-connect-7",
    );

    let encoded = serde_json::to_string(&original).expect("protocol error should serialize");
    let decoded: ProtocolError =
        serde_json::from_str(&encoded).expect("protocol error should deserialize");

    assert_eq!(decoded, original);
}

#[test]
fn error_codes_and_scopes_cover_the_wire_contract() {
    let codes = [
        ProtocolErrorCode::InvalidEnvelope,
        ProtocolErrorCode::UnsupportedVersion,
        ProtocolErrorCode::UnknownMessageType,
        ProtocolErrorCode::InvalidPayload,
        ProtocolErrorCode::LimitExceeded,
        ProtocolErrorCode::SequenceViolation,
        ProtocolErrorCode::Unauthorized,
        ProtocolErrorCode::Timeout,
        ProtocolErrorCode::PeerUnavailable,
        ProtocolErrorCode::Internal,
    ];
    let scopes = [
        ProtocolErrorScope::Message,
        ProtocolErrorScope::Channel,
        ProtocolErrorScope::Session,
        ProtocolErrorScope::Application,
    ];

    for (code, wire_name) in codes.iter().zip([
        "invalid_envelope",
        "unsupported_version",
        "unknown_message_type",
        "invalid_payload",
        "limit_exceeded",
        "sequence_violation",
        "unauthorized",
        "timeout",
        "peer_unavailable",
        "internal",
    ]) {
        let value = serde_json::to_value(ProtocolError::new(
            *code,
            false,
            ProtocolErrorScope::Message,
            "corr",
        ))
        .expect("code should serialize");
        assert_eq!(value["code"], wire_name);
    }

    for (scope, wire_name) in scopes
        .iter()
        .zip(["message", "channel", "session", "application"])
    {
        let value = serde_json::to_value(ProtocolError::new(
            ProtocolErrorCode::InvalidPayload,
            false,
            *scope,
            "corr",
        ))
        .expect("scope should serialize");
        assert_eq!(value["scope"], wire_name);
    }
}
