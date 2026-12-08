use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use peerbay::api::{AppCommandError, AppHandle, CallerContext, WindowId};
use peerbay::app::{AppRuntime, LifecycleState};
use peerbay::messages::FileMessageType;
use peerbay::session::{PeerSession, SessionState};
use peerbay::viewmodel::{AppCommand, EventBody, EventEnvelope, VIEWMODEL_SCHEMA_VERSION};
use proto::{MessageType, PROTOCOL_VERSION};
use serde_json::{Value, json};
use transport::{ChannelKind, InMemoryTransport, PeerEndpoint, Transport, TransportKind};

const DEVICE_A: &str = "123e4567-e89b-12d3-a456-426614174010";
const DEVICE_B: &str = "123e4567-e89b-12d3-a456-426614174011";
const SESSION_ID: &str = "session-headless-0001";
const NOW_MS: u64 = 1_000_000;

fn window_id(value: u64) -> eros::Result<WindowId> {
    WindowId::new(value)
}

fn local_ui(runtime: &AppRuntime, window_id: WindowId) -> AppHandle {
    AppHandle::new(runtime.clone(), CallerContext::local_ui(window_id))
}

fn next_event(receiver: &Receiver<EventEnvelope>) -> EventEnvelope {
    receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("event arrives")
}

#[test]
fn runtime_publishes_initial_snapshot_without_any_window() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;

    let handle = local_ui(&runtime, window_id(1)?);
    let snapshot = handle.snapshot()?;
    assert_eq!(snapshot.schema_version, VIEWMODEL_SCHEMA_VERSION);
    assert!(snapshot.app.ready);
    assert_eq!(snapshot.app.lifecycle, "ready");
    assert_eq!(snapshot.identity.device_id, runtime.identity().device_id());
    assert_eq!(snapshot.identity.protocol_versions, vec![PROTOCOL_VERSION]);
    assert!(snapshot.devices.is_empty());
    assert!(snapshot.sessions.is_empty());

    let events = handle.subscribe()?;
    let event = next_event(&events);
    assert_eq!(event.event_name(), "app.snapshot");
    let EventBody::Snapshot(replayed) = &event.body else {
        panic!("first event must be the initial snapshot");
    };
    assert_eq!(replayed, &snapshot);

    handle.send(AppCommand::GetSnapshot)?;
    let republished = next_event(&events);
    assert_eq!(republished, event);

    Ok(())
}

#[test]
fn resubscribing_replays_the_same_snapshot() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;

    let first_window = window_id(1)?;
    let first = local_ui(&runtime, first_window);
    let first_events = first.subscribe()?;
    let initial = next_event(&first_events);
    assert!(matches!(&initial.body, EventBody::Snapshot(_)));

    first.revoke_window(first_window)?;
    drop(first_events);
    drop(first);

    let second = local_ui(&runtime, window_id(2)?);
    let second_events = second.subscribe()?;
    let replayed = next_event(&second_events);
    assert_eq!(replayed, initial);

    let EventBody::Snapshot(expected) = &initial.body else {
        panic!("initial event must be a snapshot");
    };
    assert_eq!(&second.snapshot()?, expected);

    second.send(AppCommand::GetSnapshot)?;
    let republished = next_event(&second_events);
    assert_eq!(republished, initial);

    Ok(())
}

#[test]
fn backend_shutdown_removes_snapshot_and_closes_subscriptions() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;
    runtime.shutdown()?;

    let handle = local_ui(&runtime, window_id(1)?);
    let snapshot_error = handle.snapshot().expect_err("snapshot must be cleared");
    assert!(matches!(
        snapshot_error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::SnapshotUnavailable)
    ));

    let subscribe_error = handle
        .subscribe()
        .expect_err("subscriptions must be closed");
    assert!(matches!(
        subscribe_error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::StateUnavailable)
    ));

    let command_error = handle
        .send(AppCommand::GetSnapshot)
        .expect_err("snapshot request must fail");
    assert!(matches!(
        command_error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::SnapshotUnavailable)
    ));

    Ok(())
}

#[test]
fn snapshot_contains_no_secrets() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;
    let handle = local_ui(&runtime, window_id(1)?);
    let serialized = serde_json::to_string(&handle.snapshot()?).expect("snapshot serializes");

    for forbidden in [
        "private_key",
        "secret_key",
        "pairing_token",
        "password",
        "fingerprint",
        "session_token",
        "resume_key",
        "clipboard",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "snapshot must not serialize {forbidden}"
        );
    }

    Ok(())
}

#[test]
fn session_and_file_transfer_continue_without_a_window() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;

    let first_window = window_id(1)?;
    let first = local_ui(&runtime, first_window);
    let first_events = first.subscribe()?;
    let initial = next_event(&first_events);
    first.revoke_window(first_window)?;
    drop(first_events);
    drop(first);

    let (done_sender, done_receiver) = mpsc::channel();
    runtime.spawn_worker("headless-file-transfer", move |_context| {
        let _ = done_sender.send(run_file_transfer_fixture());
    })?;

    let result = done_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("headless file transfer completes");
    assert!(result.is_ok(), "headless file transfer failed: {result:?}");
    assert_eq!(runtime.lifecycle()?, LifecycleState::Ready);

    let reopened = local_ui(&runtime, window_id(2)?);
    let reopened_events = reopened.subscribe()?;
    let replayed = next_event(&reopened_events);
    assert_eq!(replayed, initial);

    let EventBody::Snapshot(snapshot) = &initial.body else {
        panic!("initial event must be a snapshot");
    };
    assert_eq!(&reopened.snapshot()?, snapshot);

    runtime.shutdown()?;
    assert_eq!(runtime.lifecycle()?, LifecycleState::Stopped);

    Ok(())
}

fn run_file_transfer_fixture() -> Result<(), String> {
    let (mut sender, mut receiver) = loopback_sessions().map_err(|error| error.to_string())?;
    assert_eq!(sender.state(), SessionState::Connected);
    assert_eq!(receiver.state(), SessionState::Connected);

    let offer = json!({
        "transfer_id": "transfer-headless-0001",
        "name": "fixture.bin",
        "size": 3,
    });
    send_file_message(&mut sender, FileMessageType::Offer, &offer, NOW_MS)?;
    expect_file_message(&mut receiver, FileMessageType::Offer, &offer)?;

    let chunk = json!({
        "transfer_id": "transfer-headless-0001",
        "offset": 0,
        "data": [1, 2, 3],
    });
    send_file_message(&mut sender, FileMessageType::Chunk, &chunk, NOW_MS + 1)?;
    expect_file_message(&mut receiver, FileMessageType::Chunk, &chunk)?;

    let end = json!({"transfer_id": "transfer-headless-0001"});
    send_file_message(&mut sender, FileMessageType::End, &end, NOW_MS + 2)?;
    expect_file_message(&mut receiver, FileMessageType::End, &end)?;

    Ok(())
}

fn send_file_message(
    session: &mut PeerSession,
    message: FileMessageType,
    body: &Value,
    timestamp_ms: u64,
) -> Result<(), String> {
    session
        .send_envelope(MessageType::from(message), body, timestamp_ms)
        .map_err(|error| error.to_string())
}

fn expect_file_message(
    session: &mut PeerSession,
    message: FileMessageType,
    expected: &Value,
) -> Result<(), String> {
    let received = session
        .receive_envelope::<Value>()
        .map_err(|error| error.to_string())?
        .expect("file message arrives");
    assert_eq!(received.message_type, MessageType::from(message));
    assert_eq!(&received.body, expected);
    Ok(())
}

fn loopback_sessions() -> eros::Result<(PeerSession, PeerSession)> {
    let endpoint_a = PeerEndpoint::new(DEVICE_A, "127.0.0.1:9", TransportKind::Loopback)?;
    let endpoint_b = PeerEndpoint::new(DEVICE_B, "127.0.0.1:9", TransportKind::Loopback)?;
    let (transport_a, transport_b) =
        InMemoryTransport::pair(endpoint_a.clone(), endpoint_b.clone())?;
    let transport_a = Arc::new(transport_a);
    let transport_b = Arc::new(transport_b);

    let channel_a = transport_a.open(&endpoint_b, ChannelKind::Bulk)?;
    let channel_b = transport_b
        .accept()?
        .expect("in-memory peer accepts the bulk channel");
    assert_eq!(channel_a.id(), channel_b.id());

    let now = Instant::now();
    let mut session_a = PeerSession::new(SESSION_ID, now)?;
    session_a.open_channel(transport_a, channel_a)?;
    let mut session_b = PeerSession::new(SESSION_ID, now)?;
    session_b.open_channel(transport_b, channel_b)?;

    Ok((session_a, session_b))
}
