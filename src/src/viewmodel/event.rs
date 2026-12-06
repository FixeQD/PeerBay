//! Typed, versioned event envelopes published to UI renderers.

use std::fmt::{Display, Formatter};

use identity::validate_device_id;

use super::command::validate_token;
use super::snapshot::{
    AppStatusView, AppViewModel, DeviceView, DiagnosticsSummaryView, LocalIdentityView,
    MAX_DEVICES, MAX_SESSIONS, MAX_SNAPSHOT_BYTES, MIN_EMIT_MS, SessionView,
    VIEWMODEL_SCHEMA_VERSION,
};
use crate::app::LifecycleState;

pub const EVENT_SCHEMA_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventScope {
    App,
    Operation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Started,
    Progressing,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OperationProgress {
    pub operation_id: String,
    pub state: OperationState,
    pub done: u64,
    pub total: Option<u64>,
    pub message_key: Option<String>,
}

impl OperationProgress {
    pub fn validate(&self) -> eros::Result<()> {
        validate_token("operation_id", &self.operation_id)?;

        if let Some(total) = self.total {
            if total == 0 {
                return Err(eros::error!(EventError::ZeroTotal));
            }
            if self.done > total {
                return Err(eros::error!(EventError::DoneExceedsTotal));
            }
        }

        if let Some(message_key) = &self.message_key {
            validate_token("message_key", message_key)?;
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LifecycleEvent {
    pub state: LifecycleState,
}

impl LifecycleEvent {
    pub fn validate(&self) -> eros::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewPatch {
    App(AppStatusView),
    Identity(LocalIdentityView),
    Diagnostics(DiagnosticsSummaryView),
    DeviceUpserted(DeviceView),
    DeviceRemoved { device_id: String },
    SessionUpserted(SessionView),
    SessionRemoved { session_id: String },
    DevicesReplaced(Vec<DeviceView>),
    SessionsReplaced(Vec<SessionView>),
}

impl ViewPatch {
    pub fn validate(&self) -> eros::Result<()> {
        match self {
            Self::App(_) | Self::Identity(_) | Self::Diagnostics(_) => Ok(()),
            Self::DeviceUpserted(device) => validate_device_id(&device.device_id),
            Self::DeviceRemoved { device_id } => validate_device_id(device_id),
            Self::SessionUpserted(session) => validate_token("session_id", &session.session_id),
            Self::SessionRemoved { session_id } => validate_token("session_id", session_id),
            Self::DevicesReplaced(devices) => {
                if devices.len() > MAX_DEVICES {
                    return Err(eros::error!(EventError::TooManyDevices {
                        count: devices.len()
                    }));
                }
                Ok(())
            }
            Self::SessionsReplaced(sessions) => {
                if sessions.len() > MAX_SESSIONS {
                    return Err(eros::error!(EventError::TooManySessions {
                        count: sessions.len()
                    }));
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventBody {
    Snapshot(AppViewModel),
    Patch(ViewPatch),
    Progress(OperationProgress),
    Lifecycle(LifecycleEvent),
}

impl EventBody {
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::Snapshot(_) => "app.snapshot",
            Self::Patch(_) => "app.patch",
            Self::Progress(_) => "operation.progress",
            Self::Lifecycle(_) => "app.lifecycle",
        }
    }

    pub fn validate(&self) -> eros::Result<()> {
        match self {
            Self::Snapshot(snapshot) => {
                if snapshot.schema_version != VIEWMODEL_SCHEMA_VERSION {
                    return Err(eros::error!(EventError::SnapshotSchemaVersion));
                }
                let size = serde_json::to_string(snapshot)
                    .map_err(|_| eros::error!(EventError::Serialization))?
                    .len();
                if size > MAX_SNAPSHOT_BYTES {
                    return Err(eros::error!(EventError::SnapshotTooLarge { size }));
                }
                Ok(())
            }
            Self::Patch(patch) => patch.validate(),
            Self::Progress(progress) => progress.validate(),
            Self::Lifecycle(lifecycle) => lifecycle.validate(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventEnvelope {
    pub schema_version: u16,
    pub event_id: String,
    pub emitted_at_ms: u64,
    pub scope: EventScope,
    pub body: EventBody,
}

impl EventEnvelope {
    pub fn new(
        event_id: impl Into<String>,
        emitted_at_ms: u64,
        scope: EventScope,
        body: EventBody,
    ) -> eros::Result<Self> {
        let envelope = Self {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: event_id.into(),
            emitted_at_ms,
            scope,
            body,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn validate(&self) -> eros::Result<()> {
        if self.schema_version != EVENT_SCHEMA_VERSION {
            return Err(eros::error!(EventError::UnsupportedSchemaVersion {
                version: self.schema_version
            }));
        }

        validate_token("event_id", &self.event_id)?;

        if self.emitted_at_ms < MIN_EMIT_MS {
            return Err(eros::error!(EventError::EmittedAtTooOld {
                value: self.emitted_at_ms
            }));
        }

        self.body.validate()
    }

    pub fn event_name(&self) -> &'static str {
        self.body.event_name()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EventError {
    UnsupportedSchemaVersion { version: u16 },
    EmittedAtTooOld { value: u64 },
    SnapshotSchemaVersion,
    SnapshotTooLarge { size: usize },
    TooManyDevices { count: usize },
    TooManySessions { count: usize },
    ZeroTotal,
    DoneExceedsTotal,
    Serialization,
}

impl Display for EventError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { version } => {
                write!(formatter, "event schema version {version} is not supported")
            }
            Self::EmittedAtTooOld { value } => write!(
                formatter,
                "event timestamp {value} is before the minimum accepted value"
            ),
            Self::SnapshotSchemaVersion => {
                write!(
                    formatter,
                    "snapshot schema version does not match event schema"
                )
            }
            Self::SnapshotTooLarge { size } => write!(
                formatter,
                "serialized snapshot is {size} bytes, limit is {MAX_SNAPSHOT_BYTES}"
            ),
            Self::TooManyDevices { count } => write!(
                formatter,
                "patch would contain {count} devices, limit is {MAX_DEVICES}"
            ),
            Self::TooManySessions { count } => write!(
                formatter,
                "patch would contain {count} sessions, limit is {MAX_SESSIONS}"
            ),
            Self::ZeroTotal => write!(formatter, "progress total must be greater than zero"),
            Self::DoneExceedsTotal => write!(formatter, "progress done exceeds total"),
            Self::Serialization => {
                write!(formatter, "event could not be serialized for size check")
            }
        }
    }
}

impl std::error::Error for EventError {}
