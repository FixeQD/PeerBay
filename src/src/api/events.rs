use std::sync::{
    Arc, RwLock,
    mpsc::{Receiver, SyncSender, sync_channel},
};

use crate::viewmodel::{AppViewModel, EventBody, EventEnvelope};

pub(crate) const EVENT_SUBSCRIBER_QUEUE_CAPACITY: usize = 64;
pub(crate) const MAX_EVENT_SUBSCRIBERS: usize = 128;

#[derive(Clone)]
pub(crate) struct EventHub {
    inner: Arc<RwLock<EventHubState>>,
}

#[derive(Default)]
struct EventHubState {
    subscribers: Vec<EventSubscriber>,
    latest_snapshot: Option<EventEnvelope>,
    closed: bool,
}

struct EventSubscriber {
    window_id: super::WindowId,
    sender: SyncSender<EventEnvelope>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PublishReport {
    pub delivered: usize,
    pub full: usize,
    pub disconnected: usize,
}

impl EventHub {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(EventHubState::default())),
        }
    }

    pub(crate) fn subscribe(
        &self,
        window_id: super::WindowId,
    ) -> eros::Result<Receiver<EventEnvelope>> {
        let (sender, receiver) = sync_channel(EVENT_SUBSCRIBER_QUEUE_CAPACITY);
        let mut state = self.lock_write()?;

        if state.closed {
            return Err(eros::error!(super::AppCommandError::StateUnavailable));
        }

        if state.subscribers.len() >= MAX_EVENT_SUBSCRIBERS {
            return Err(eros::error!(super::AppCommandError::StateUnavailable));
        }

        let replay = match &state.latest_snapshot {
            Some(event) => Some(validate_for_emission(event.clone())?),
            None => None,
        };
        state.subscribers.push(EventSubscriber {
            window_id,
            sender: sender.clone(),
        });

        if let Some(event) = replay
            && sender.try_send(event).is_err()
        {
            state.subscribers.pop();
            return Err(eros::error!(super::AppCommandError::StateUnavailable));
        }

        Ok(receiver)
    }

    pub(crate) fn publish(&self, event: EventEnvelope) -> eros::Result<PublishReport> {
        let event = validate_for_emission(event)?;
        let mut state = self.lock_write()?;

        if state.closed {
            return Err(eros::error!(super::AppCommandError::StateUnavailable));
        }

        if matches!(event.body, EventBody::Snapshot(_)) {
            state.latest_snapshot = Some(event.clone());
        }

        Ok(deliver(&mut state, event))
    }

    pub(crate) fn republish_snapshot(&self) -> eros::Result<PublishReport> {
        let mut state = self.lock_write()?;
        if state.closed {
            return Err(eros::error!(super::AppCommandError::SnapshotUnavailable));
        }
        let event = state
            .latest_snapshot
            .as_ref()
            .ok_or_else(|| eros::error!(super::AppCommandError::SnapshotUnavailable))?
            .clone();
        let event = validate_for_emission(event)?;

        Ok(deliver(&mut state, event))
    }

    pub(crate) fn snapshot(&self) -> eros::Result<AppViewModel> {
        let state = self
            .inner
            .read()
            .map_err(|_| eros::error!(super::AppCommandError::StateUnavailable))?;
        if state.closed {
            return Err(eros::error!(super::AppCommandError::SnapshotUnavailable));
        }
        let event = state
            .latest_snapshot
            .as_ref()
            .ok_or_else(|| eros::error!(super::AppCommandError::SnapshotUnavailable))?;
        let event = validate_for_emission(event.clone())?;

        match event.body {
            EventBody::Snapshot(snapshot) => Ok(snapshot),
            EventBody::Patch(_) | EventBody::Progress(_) | EventBody::Lifecycle(_) => {
                Err(eros::error!(super::AppCommandError::StateUnavailable))
            }
        }
    }

    pub(crate) fn revoke_window(&self, window_id: super::WindowId) -> eros::Result<()> {
        let mut state = self.lock_write()?;
        state
            .subscribers
            .retain(|subscriber| subscriber.window_id != window_id);
        Ok(())
    }

    pub(crate) fn close_all(&self) -> eros::Result<()> {
        let mut state = self.lock_write()?;
        state.closed = true;
        state.subscribers.clear();
        state.latest_snapshot = None;
        Ok(())
    }

    fn lock_write(&self) -> eros::Result<std::sync::RwLockWriteGuard<'_, EventHubState>> {
        self.inner
            .write()
            .map_err(|_| eros::error!(super::AppCommandError::StateUnavailable))
    }
}

fn deliver(state: &mut EventHubState, event: EventEnvelope) -> PublishReport {
    let mut report = PublishReport::default();
    state.subscribers.retain(
        |subscriber| match subscriber.sender.try_send(event.clone()) {
            Ok(()) => {
                report.delivered += 1;
                true
            }
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                report.full += 1;
                true
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                report.disconnected += 1;
                false
            }
        },
    );
    report
}

/// Re-validates a typed event at the emission boundary
fn validate_for_emission(event: EventEnvelope) -> eros::Result<EventEnvelope> {
    event.validate()?;
    Ok(event)
}
