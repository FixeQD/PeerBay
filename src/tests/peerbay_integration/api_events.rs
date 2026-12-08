use std::sync::mpsc::{Receiver, TryRecvError};

use peerbay::api::{AppCommandError, AppHandle, CallerContext, WindowId};
use peerbay::app::{AppRuntime, LifecycleState};
use peerbay::viewmodel::{AppCommand, EventBody, EventEnvelope, EventScope, LifecycleEvent};

const MAX_TEST_SUBSCRIBERS: usize = 128;

fn window_id(value: u64) -> eros::Result<WindowId> {
    WindowId::new(value)
}

fn local_ui(runtime: &AppRuntime, window_id: WindowId) -> AppHandle {
    AppHandle::new(runtime.clone(), CallerContext::local_ui(window_id))
}

fn drain_events(receiver: &Receiver<EventEnvelope>) -> eros::Result<Vec<EventEnvelope>> {
    let mut events = Vec::new();
    loop {
        match receiver.try_recv() {
            Ok(event) => {
                event.validate()?;
                events.push(event);
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => return Ok(events),
        }
    }
}

fn lifecycle_states(events: &[EventEnvelope]) -> Vec<LifecycleState> {
    events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::Lifecycle(LifecycleEvent { state }) => Some(*state),
            _ => None,
        })
        .collect()
}

fn snapshot_count(events: &[EventEnvelope]) -> usize {
    events
        .iter()
        .filter(|event| matches!(&event.body, EventBody::Snapshot(_)))
        .count()
}

#[test]
fn lifecycle_events_fan_out_to_every_window() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let first = local_ui(&runtime, window_id(1)?);
    let second = local_ui(&runtime, window_id(2)?);
    let first_events = first.subscribe()?;
    let second_events = second.subscribe()?;

    runtime.start()?;

    let first_events = drain_events(&first_events)?;
    let second_events = drain_events(&second_events)?;
    let expected = vec![
        LifecycleState::LoadingIdentity,
        LifecycleState::LoadingStore,
        LifecycleState::StartingPlatform,
        LifecycleState::StartingDiscovery,
        LifecycleState::Ready,
    ];

    assert_eq!(lifecycle_states(&first_events), expected);
    assert_eq!(lifecycle_states(&second_events), expected);
    assert_eq!(first_events, second_events);
    assert_eq!(snapshot_count(&first_events), 1);
    assert_eq!(snapshot_count(&second_events), 1);
    assert!(first_events.iter().all(|event| {
        matches!(event.event_name(), "app.lifecycle" | "app.snapshot")
            && event.scope == EventScope::App
            && event.schema_version == peerbay::viewmodel::EVENT_SCHEMA_VERSION
    }));

    Ok(())
}

#[test]
fn cloned_handles_share_the_same_event_hub() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = local_ui(&runtime, window_id(1)?);
    let cloned = handle.clone();
    let first_events = handle.subscribe()?;
    let second_events = cloned.subscribe()?;

    runtime.start()?;

    let first_events = drain_events(&first_events)?;
    let second_events = drain_events(&second_events)?;

    assert_eq!(first_events, second_events);
    assert_eq!(snapshot_count(&first_events), 1);
    assert_eq!(
        lifecycle_states(&first_events),
        vec![
            LifecycleState::LoadingIdentity,
            LifecycleState::LoadingStore,
            LifecycleState::StartingPlatform,
            LifecycleState::StartingDiscovery,
            LifecycleState::Ready,
        ]
    );

    Ok(())
}

#[test]
fn subscription_and_snapshot_require_an_authorized_caller() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let untrusted = AppHandle::new(runtime.clone(), CallerContext::untrusted(window_id(1)?));

    assert!(untrusted.subscribe().is_err());
    assert!(untrusted.snapshot().is_err());

    let window_id = window_id(2)?;
    let revoked = local_ui(&runtime, window_id);
    revoked.revoke_window(window_id)?;

    assert!(revoked.subscribe().is_err());
    assert!(revoked.snapshot().is_err());

    Ok(())
}

#[test]
fn local_jni_receives_the_same_lifecycle_events() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = AppHandle::new(runtime.clone(), CallerContext::local_jni(window_id(1)?));
    let events = handle.subscribe()?;

    runtime.start()?;

    let events = drain_events(&events)?;
    assert_eq!(snapshot_count(&events), 1);
    assert_eq!(
        lifecycle_states(&events),
        vec![
            LifecycleState::LoadingIdentity,
            LifecycleState::LoadingStore,
            LifecycleState::StartingPlatform,
            LifecycleState::StartingDiscovery,
            LifecycleState::Ready,
        ]
    );

    Ok(())
}

#[test]
fn revoking_a_window_closes_its_subscription() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let first = local_ui(&runtime, window_id(1)?);
    let second_window = window_id(2)?;
    let second = local_ui(&runtime, second_window);
    let first_events = first.subscribe()?;
    let second_events = second.subscribe()?;

    second.revoke_window(second_window)?;
    runtime.transition(LifecycleState::LoadingIdentity)?;

    let first_events = drain_events(&first_events)?;
    assert_eq!(
        lifecycle_states(&first_events),
        vec![LifecycleState::LoadingIdentity]
    );
    assert!(matches!(
        second_events.try_recv(),
        Err(TryRecvError::Disconnected)
    ));

    Ok(())
}

#[test]
fn shutdown_delivers_the_stopped_event_and_closes_subscriptions() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;
    let handle = local_ui(&runtime, window_id(1)?);
    let events = handle.subscribe()?;

    handle.send(AppCommand::Shutdown)?;

    assert_eq!(runtime.lifecycle()?, LifecycleState::Stopped);
    let drained = drain_events(&events)?;
    assert_eq!(snapshot_count(&drained), 1);
    assert_eq!(
        lifecycle_states(&drained),
        vec![LifecycleState::ShuttingDown, LifecycleState::Stopped]
    );
    assert!(matches!(events.try_recv(), Err(TryRecvError::Disconnected)));
    assert!(handle.snapshot().is_err());
    assert!(handle.subscribe().is_err());

    Ok(())
}

#[test]
fn subscription_is_quiet_until_the_backend_publishes_an_event() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = local_ui(&runtime, window_id(1)?);
    let events = handle.subscribe()?;

    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
    assert!(handle.send(AppCommand::GetSnapshot).is_err());
    assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));

    Ok(())
}

#[test]
fn subscriber_count_is_bounded() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let mut subscriptions = Vec::new();

    for index in 1..=MAX_TEST_SUBSCRIBERS {
        let handle = local_ui(&runtime, window_id(index as u64)?);
        subscriptions.push(handle.subscribe()?);
    }

    let extra = local_ui(&runtime, window_id(MAX_TEST_SUBSCRIBERS as u64 + 1)?);
    let error = extra
        .subscribe()
        .expect_err("subscriber limit must reject another window");
    assert!(matches!(
        error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::StateUnavailable)
    ));
    assert_eq!(subscriptions.len(), MAX_TEST_SUBSCRIBERS);

    Ok(())
}

#[test]
fn disconnected_subscribers_are_pruned_when_an_event_is_published() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;

    for index in 1..=MAX_TEST_SUBSCRIBERS {
        let handle = local_ui(&runtime, window_id(index as u64)?);
        drop(handle.subscribe()?);
    }

    runtime.transition(LifecycleState::LoadingIdentity)?;

    for index in 1..=MAX_TEST_SUBSCRIBERS {
        let handle = local_ui(&runtime, window_id(index as u64)?);
        handle.subscribe()?;
    }

    Ok(())
}

#[test]
fn emitted_lifecycle_events_contain_no_secrets_or_private_payloads() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = local_ui(&runtime, window_id(1)?);
    let events = handle.subscribe()?;

    runtime.start()?;

    for event in drain_events(&events)? {
        let serialized = serde_json::to_string(&event).expect("event serializes");
        for forbidden in [
            "private_key",
            "secret_key",
            "pairing_token",
            "password",
            "clipboard_contents",
            "clipboard_text",
            "session_token",
            "resume_key",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "event must not serialize {forbidden}"
            );
        }
    }

    Ok(())
}
