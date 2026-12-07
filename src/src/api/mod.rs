use std::collections::BTreeSet;
use std::fmt::{Display, Formatter};
use std::num::NonZeroU64;
use std::sync::{Arc, RwLock};

use eros::Context;
use uuid::Uuid;

use crate::app::AppRuntime;
use crate::viewmodel::AppCommand;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowId(NonZeroU64);

impl WindowId {
    pub fn new(value: u64) -> eros::Result<Self> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or_else(|| eros::error!(AppCommandError::InvalidWindowId))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandCaller {
    LocalUi,
    LocalJni,
    Untrusted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerContext {
    caller: CommandCaller,
    window_id: WindowId,
}

impl CallerContext {
    pub fn local_ui(window_id: WindowId) -> Self {
        Self {
            caller: CommandCaller::LocalUi,
            window_id,
        }
    }

    pub fn local_jni(window_id: WindowId) -> Self {
        Self {
            caller: CommandCaller::LocalJni,
            window_id,
        }
    }

    pub fn untrusted(window_id: WindowId) -> Self {
        Self {
            caller: CommandCaller::Untrusted,
            window_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CorrelationId(Uuid);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub correlation_id: CorrelationId,
}

impl CommandResult {
    fn completed() -> Self {
        Self {
            correlation_id: CorrelationId(Uuid::new_v4()),
        }
    }
}

#[derive(Clone)]
pub struct AppHandle {
    runtime: AppRuntime,
    caller: CallerContext,
    authorized_windows: Arc<RwLock<BTreeSet<WindowId>>>,
}

impl AppHandle {
    pub fn new(runtime: AppRuntime, caller: CallerContext) -> Self {
        let window_id = caller.window_id;
        let mut authorized_windows = BTreeSet::new();
        authorized_windows.insert(window_id);

        Self {
            runtime,
            caller,
            authorized_windows: Arc::new(RwLock::new(authorized_windows)),
        }
    }

    pub fn revoke_window(&self, window_id: WindowId) -> eros::Result<()> {
        let mut authorized_windows = self
            .authorized_windows
            .write()
            .map_err(|_| eros::error!(AppCommandError::StateUnavailable))?;
        authorized_windows.remove(&window_id);
        Ok(())
    }

    pub fn send(&self, command: AppCommand) -> eros::Result<CommandResult> {
        command.validate().context("validate app command")?;
        authorize(&self.caller, &command, &self.authorized_windows)
            .context("authorize app command")?;

        match command {
            AppCommand::GetSnapshot => {
                self.runtime.lifecycle().context("read snapshot state")?;
            }
            AppCommand::GetDiagnostics => {
                self.runtime
                    .active_worker_count()
                    .context("read diagnostics")?;
            }
            AppCommand::Shutdown => self.runtime.shutdown().context("shut down app runtime")?,
        }

        Ok(CommandResult::completed())
    }
}

fn authorize(
    caller: &CallerContext,
    _command: &AppCommand,
    authorized_windows: &RwLock<BTreeSet<WindowId>>,
) -> eros::Result<()> {
    match caller.caller {
        CommandCaller::LocalUi | CommandCaller::LocalJni => {}
        CommandCaller::Untrusted => return Err(eros::error!(AppCommandError::Unauthorized)),
    }

    let authorized_windows = authorized_windows
        .read()
        .map_err(|_| eros::error!(AppCommandError::StateUnavailable))?;
    if !authorized_windows.contains(&caller.window_id) {
        return Err(eros::error!(AppCommandError::Unauthorized));
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppCommandError {
    InvalidWindowId,
    Unauthorized,
    StateUnavailable,
}

impl Display for AppCommandError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidWindowId => write!(formatter, "window id must be non-zero"),
            Self::Unauthorized => write!(formatter, "command caller is not authorized"),
            Self::StateUnavailable => write!(formatter, "command dispatcher state is unavailable"),
        }
    }
}

impl std::error::Error for AppCommandError {}
