//! Native host harness for the `erand-nats.wasm` Component Model artifact.
//!
//! This crate demonstrates the "broader transport solution" integration
//! point named in the task: loading the compiled `erend:nats@0.2.0`
//! component via `wasmtime`, wiring WASI 0.2 (`sockets`/`clocks`/`random`)
//! per the least-privilege capability table in the security architecture
//! doc (§7.2 — network capability granted, filesystem denied), and calling
//! its exported `nats-transport`/`erand-nats-bridge` interfaces.
//!
//! It also doubles as the integration-test harness (see `tests/`) proving
//! end-to-end NATS pub/sub through the real compiled component talking to
//! `erand-nats-testkit`'s mock NATS server over real TCP sockets.

use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::error::Context;
use wasmtime::Result;
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

// The `wit/world.wit` file bundled in this crate declares only the
// `erend:nats@0.2.0` package's two exported interfaces — see that file's
// header comment for why the (very large) set of WASI *imports* the real
// compiled `erand_nats.wasm` needs is deliberately **not** re-declared
// here: those are satisfied at instantiation time by
// `wasmtime_wasi::p2::add_to_linker_sync`, independent of this Rust-side
// world.
wasmtime::component::bindgen!({
    path: "wit",
    world: "root",
});

/// Per-`Store` state: WASI context plus the resource table WASI needs.
/// erand-nats's own component state (identity, connection, etc.) lives
/// entirely *inside* the WASM linear memory, not here — this struct only
/// carries what the *host* needs to satisfy WASI imports.
pub struct HostState {
    table: ResourceTable,
    wasi: WasiCtx,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// A loaded, instantiated erand-nats component, ready to drive via its
/// `nats-transport`/`erand-nats-bridge` exports.
pub struct ErandNatsInstance {
    store: Store<HostState>,
    world: Root,
}

impl ErandNatsInstance {
    /// Load and instantiate `wasm_path` with the least-privilege WASI
    /// capability set for the "NATS Runtime" role (security doc §7.2):
    /// network access via `inherit_network()`/`allow_tcp(true)`, clocks
    /// and random inherited from the host, **no filesystem preopens**.
    pub fn load(wasm_path: &str) -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);
        let engine = Engine::new(&config).context("creating wasmtime engine")?;

        let component = Component::from_file(&engine, wasm_path)
            .with_context(|| format!("loading component from {wasm_path}"))?;

        let mut linker = Linker::<HostState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .context("adding WASI p2 (sync) to linker")?;

        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder
            .inherit_network()
            .allow_tcp(true)
            .allow_ip_name_lookup(true)
            .allow_udp(false)
            .inherit_stdout()
            .inherit_stderr();
        let wasi = wasi_builder.build();

        let state = HostState {
            table: ResourceTable::new(),
            wasi,
        };
        let mut store = Store::new(&engine, state);

        let world = Root::instantiate(&mut store, &component, &linker)
            .context("instantiating erand-nats component")?;

        Ok(Self { store, world })
    }

    pub fn init_bridge(&mut self, config_json: &str) -> Result<Result<(), String>> {
        self.world
            .erend_nats_erand_nats_bridge()
            .call_init(&mut self.store, config_json)
    }

    pub fn get_identity(&mut self) -> Result<Result<String, String>> {
        self.world
            .erend_nats_erand_nats_bridge()
            .call_get_identity(&mut self.store)
    }

    pub fn issue_credential(
        &mut self,
        subject_node_id: &str,
        subject_sig_public_key: &[u8],
        permissions_json: &str,
        ttl_secs: u64,
    ) -> Result<Result<Vec<u8>, String>> {
        self.world
            .erend_nats_erand_nats_bridge()
            .call_issue_credential(
                &mut self.store,
                subject_node_id,
                subject_sig_public_key,
                permissions_json,
                ttl_secs,
            )
    }

    /// Verify a peer-presented credential against a list of trusted
    /// `(node_id, ml_dsa_65_sig_public_key)` issuer pairs.
    ///
    /// The key half is load-bearing: a credential carries the public key its
    /// own signature is verified against, so an issuer list of bare node ids
    /// cannot reject one minted by an attacker naming a trusted node.
    pub fn verify_credential(
        &mut self,
        credential_bytes: &[u8],
        trusted_issuers: &[(String, Vec<u8>)],
    ) -> Result<Result<bool, String>> {
        self.world
            .erend_nats_erand_nats_bridge()
            .call_verify_credential(&mut self.store, credential_bytes, trusted_issuers)
    }

    /// Mark the erand-nats identity's local revocation registry as
    /// having completed at least one sync pass — required before
    /// `verify_credential`'s fail-closed revocation check will return
    /// `Ok(_)` rather than treating the credential as unverifiable (see
    /// `erand_nats::revocation::RevocationRegistry` doc comments).
    pub fn mark_revocation_synced(&mut self) -> Result<Result<(), String>> {
        self.world
            .erend_nats_erand_nats_bridge()
            .call_mark_revocation_synced(&mut self.store)
    }

    pub fn nats_connect(
        &mut self,
        credential_bytes: &[u8],
        cluster_urls: &[String],
    ) -> Result<Result<(), crate::exports::erend::nats::nats_transport::NatsError>> {
        self.world.erend_nats_nats_transport().call_nats_connect(
            &mut self.store,
            credential_bytes,
            cluster_urls,
        )
    }

    pub fn nats_connect_v3_begin(
        &mut self,
        urls: &[String],
    ) -> Result<
        Result<
            exports::erend::nats::nats_transport::Vat3Binding,
            exports::erend::nats::nats_transport::NatsError,
        >,
    > {
        self.world
            .erend_nats_nats_transport()
            .call_nats_connect_v3_begin(&mut self.store, urls)
    }

    pub fn nats_connect_v3_finish(
        &mut self,
        validator_id: &str,
        proof: &[u8],
    ) -> Result<Result<(), exports::erend::nats::nats_transport::NatsError>> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_connect_v3_finish(&mut self.store, validator_id, proof)
    }

    pub fn nats_disconnect(
        &mut self,
    ) -> Result<Result<(), exports::erend::nats::nats_transport::NatsError>> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_disconnect(&mut self.store)
    }

    pub fn nats_request(
        &mut self,
        subject: &str,
        payload: &[u8],
        timeout_ms: u32,
    ) -> Result<
        Result<
            exports::erend::nats::nats_transport::NatsMessage,
            exports::erend::nats::nats_transport::NatsError,
        >,
    > {
        self.world.erend_nats_nats_transport().call_nats_request(
            &mut self.store,
            subject,
            payload,
            timeout_ms,
        )
    }

    pub fn nats_publish(
        &mut self,
        subject: &str,
        payload: &[u8],
        headers: &[(String, String)],
    ) -> Result<Result<(), exports::erend::nats::nats_transport::NatsError>> {
        self.world.erend_nats_nats_transport().call_nats_publish(
            &mut self.store,
            subject,
            payload,
            headers,
        )
    }

    pub fn nats_subscribe(
        &mut self,
        subject_pattern: &str,
    ) -> Result<Result<u64, exports::erend::nats::nats_transport::NatsError>> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_subscribe(&mut self.store, subject_pattern)
    }

    pub fn nats_poll(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<exports::erend::nats::nats_transport::NatsMessage>> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_poll(&mut self.store, subscription_id)
    }

    pub fn nats_connection_state(&mut self) -> Result<String> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_connection_state(&mut self.store)
    }

    pub fn nats_health_check(&mut self) -> Result<String> {
        self.world
            .erend_nats_nats_transport()
            .call_nats_health_check(&mut self.store)
    }
}
