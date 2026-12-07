use std::sync::{Arc, RwLock};

use eros::Context;
use uuid::Uuid;

use identity::{DeviceIdentity, IdentityKeyPair, IdentityKeyStore, TransportCertificate};

use crate::api::EventHub;
use crate::viewmodel::{EventBody, EventEnvelope, EventScope, LifecycleEvent, MIN_EMIT_MS};

use super::{AppState, LifecycleState, WorkerContext, WorkerSupervisor};

#[derive(Clone)]
pub struct AppRuntime {
    state: Arc<AppState>,
    workers: Arc<WorkerSupervisor>,
    identity: Arc<DeviceIdentity>,
    identity_keys: Arc<RwLock<IdentityKeyStore>>,
    transport_certificate: Arc<TransportCertificate>,
    tokio_runtime: Arc<tokio::runtime::Runtime>,
    events: Arc<EventHub>,
}

#[allow(dead_code)]
impl AppRuntime {
    pub fn new() -> Self {
        Self::try_new().expect("PeerBay runtime identity initialization should succeed")
    }

    pub fn try_new() -> eros::Result<Self> {
        let identity = Arc::new(DeviceIdentity::generate());
        let transport_certificate = Arc::new(TransportCertificate::generate_for_device(
            identity.device_id(),
        )?);

        Ok(Self {
            state: Arc::new(AppState::new()),
            workers: Arc::new(WorkerSupervisor::new()),
            identity,
            identity_keys: Arc::new(RwLock::new(IdentityKeyStore::generated())),
            transport_certificate,
            tokio_runtime: Arc::new(
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio runtime build"),
            ),
            events: Arc::new(EventHub::new()),
        })
    }

    pub(crate) fn event_hub(&self) -> EventHub {
        self.events.as_ref().clone()
    }

    pub fn transport_certificate(&self) -> Arc<TransportCertificate> {
        Arc::clone(&self.transport_certificate)
    }

    pub fn identity(&self) -> DeviceIdentity {
        self.identity.as_ref().clone()
    }

    pub fn identity_public_key(&self) -> eros::Result<[u8; 32]> {
        let store = self.identity_keys.read().map_err(|_| {
            eros::error!("identity key store lock poisoned").context("read identity key store")
        })?;
        Ok(store.load()?.public_key_bytes())
    }

    pub fn with_identity_private_key<R>(
        &self,
        callback: impl FnOnce(&[u8; 32]) -> R,
    ) -> eros::Result<R> {
        let store = self.identity_keys.read().map_err(|_| {
            eros::error!("identity key store lock poisoned").context("read identity key store")
        })?;
        Ok(store.load()?.with_private_key(callback))
    }

    pub fn replace_identity_keypair(&self, keypair: IdentityKeyPair) -> eros::Result<()> {
        let mut store = self.identity_keys.write().map_err(|_| {
            eros::error!("identity key store lock poisoned").context("write identity key store")
        })?;
        store.save(keypair);
        Ok(())
    }

    pub fn clear_identity_keypair(&self) -> eros::Result<()> {
        let mut store = self.identity_keys.write().map_err(|_| {
            eros::error!("identity key store lock poisoned").context("write identity key store")
        })?;
        store.clear();
        Ok(())
    }

    pub fn start(&self) -> eros::Result<()> {
        self.transition(LifecycleState::LoadingIdentity)
            .context("load application identity")?;
        self.transition(LifecycleState::LoadingStore)
            .context("load application store")?;
        self.transition(LifecycleState::StartingPlatform)
            .context("start platform ports")?;
        self.transition(LifecycleState::StartingDiscovery)
            .context("start discovery")?;
        self.transition(LifecycleState::Ready)
            .context("mark runtime ready")
    }

    pub fn shutdown(&self) -> eros::Result<()> {
        if self.state.lifecycle()? == LifecycleState::Stopped {
            return Ok(());
        }

        match self.state.lifecycle()? {
            LifecycleState::Created => {
                self.transition(LifecycleState::ShuttingDown)?;
            }
            LifecycleState::LoadingIdentity
            | LifecycleState::LoadingStore
            | LifecycleState::StartingPlatform
            | LifecycleState::StartingDiscovery
            | LifecycleState::Ready => {
                self.transition(LifecycleState::ShuttingDown)?;
            }
            LifecycleState::ShuttingDown | LifecycleState::Stopped => {}
        }

        let workers = Arc::clone(&self.workers);
        self.tokio_runtime.block_on(async move {
            let _ = workers.shutdown().await;
        });
        self.transition(LifecycleState::Stopped)
            .context("mark runtime stopped")
    }

    pub fn lifecycle(&self) -> eros::Result<LifecycleState> {
        self.state.lifecycle()
    }

    pub fn transition(&self, next: LifecycleState) -> eros::Result<()> {
        self.state.transition(next)?;
        self.publish_lifecycle(next)
    }

    fn publish_lifecycle(&self, state: LifecycleState) -> eros::Result<()> {
        // A broken wall clock must not stop the runtime from starting or stopping.
        let emitted_at_ms = now_ms().max(MIN_EMIT_MS);
        let event = EventEnvelope::new(
            Uuid::new_v4().to_string(),
            emitted_at_ms,
            EventScope::App,
            EventBody::Lifecycle(LifecycleEvent { state }),
        )
        .context("build lifecycle event")?;
        self.events
            .publish(event)
            .context("publish lifecycle event")?;
        Ok(())
    }

    pub fn spawn_worker<F>(&self, name: &str, worker: F) -> eros::Result<()>
    where
        F: FnOnce(WorkerContext) + Send + 'static,
    {
        if self.lifecycle()? != LifecycleState::Ready {
            return Err(eros::error!("application runtime is not ready"));
        }
        let workers = Arc::clone(&self.workers);
        let name = name.to_owned();
        self.tokio_runtime
            .block_on(async move { workers.spawn(&name, worker).await })
    }

    pub fn active_worker_count(&self) -> eros::Result<usize> {
        let workers = Arc::clone(&self.workers);
        self.tokio_runtime
            .block_on(async move { workers.active_count().await })
    }
}

impl Default for AppRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
