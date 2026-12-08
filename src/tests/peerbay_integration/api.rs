use peerbay::api::{AppCommandError, AppHandle, CallerContext, WindowId};
use peerbay::app::{AppRuntime, LifecycleState};
use peerbay::viewmodel::AppCommand;

fn window_id() -> eros::Result<WindowId> {
    WindowId::new(1)
}

fn started_runtime() -> eros::Result<AppRuntime> {
    let runtime = AppRuntime::try_new()?;
    runtime.start()?;
    Ok(runtime)
}

fn local_ui(runtime: AppRuntime, window_id: WindowId) -> AppHandle {
    AppHandle::new(runtime, CallerContext::local_ui(window_id))
}

#[test]
fn window_id_rejects_zero() {
    assert!(WindowId::new(0).is_err());
}

#[test]
fn app_commands_are_validated_authorized_and_dispatched() -> eros::Result<()> {
    let runtime = started_runtime()?;
    let window_id = window_id()?;
    let handle = local_ui(runtime.clone(), window_id);

    handle.send(AppCommand::GetDiagnostics)?;
    handle.send(AppCommand::Shutdown)?;

    assert_eq!(runtime.lifecycle()?, LifecycleState::Stopped);
    Ok(())
}

#[test]
fn snapshot_requests_report_unavailable_before_runtime_start() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = local_ui(runtime, window_id()?);

    let command_error = handle
        .send(AppCommand::GetSnapshot)
        .expect_err("no snapshot exists before the runtime is ready");
    assert!(matches!(
        command_error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::SnapshotUnavailable)
    ));

    let snapshot_error = handle.snapshot().expect_err("snapshot must be unavailable");
    assert!(matches!(
        snapshot_error.downcast_inner::<AppCommandError>(),
        Ok(AppCommandError::SnapshotUnavailable)
    ));

    Ok(())
}

#[test]
fn snapshot_requests_return_the_initial_snapshot_after_start() -> eros::Result<()> {
    let runtime = started_runtime()?;
    let handle = local_ui(runtime.clone(), window_id()?);

    let snapshot = handle.snapshot()?;
    assert!(snapshot.app.ready);
    assert_eq!(snapshot.identity.device_id, runtime.identity().device_id());

    handle.send(AppCommand::GetSnapshot)?;

    Ok(())
}

#[test]
fn local_jni_uses_the_same_command_contract() -> eros::Result<()> {
    let runtime = AppRuntime::try_new()?;
    let handle = AppHandle::new(runtime.clone(), CallerContext::local_jni(window_id()?));

    handle.send(AppCommand::Shutdown)?;

    assert_eq!(runtime.lifecycle()?, LifecycleState::Stopped);
    Ok(())
}

#[test]
fn untrusted_callers_cannot_execute_commands() -> eros::Result<()> {
    let runtime = started_runtime()?;
    let handle = AppHandle::new(runtime.clone(), CallerContext::untrusted(window_id()?));

    assert!(handle.send(AppCommand::Shutdown).is_err());
    assert_eq!(runtime.lifecycle()?, LifecycleState::Ready);
    Ok(())
}

#[test]
fn revoked_windows_cannot_execute_commands() -> eros::Result<()> {
    let runtime = started_runtime()?;
    let window_id = window_id()?;
    let handle = local_ui(runtime.clone(), window_id);

    handle.revoke_window(window_id)?;

    assert!(handle.send(AppCommand::Shutdown).is_err());
    assert_eq!(runtime.lifecycle()?, LifecycleState::Ready);
    Ok(())
}

#[test]
fn shutdown_is_idempotent() -> eros::Result<()> {
    let runtime = started_runtime()?;
    let handle = local_ui(runtime, window_id()?);

    handle.send(AppCommand::Shutdown)?;
    handle.send(AppCommand::Shutdown)?;

    Ok(())
}
