// @dive-file: Smol Machines Cloud transport backing the chevalier-sandbox facade.
// @dive-rel: Called only by ManagedControl::Smol so Nym and chevalier consumers keep one sandbox API.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

use crate::proto::bracket::portproxy::v1::DirectoryEntry;
use crate::proto::vmd::v1::VmState;
use crate::{
    ExecEvent, ExecHandle, ExecInput, ExecOptions, ForkOptions, ForkResult,
    MOUNT_CREDENTIAL_PLACEHOLDER, Result, Sandbox, SandboxError, Session, SessionInfo,
    SessionVmAction, SharedMount, ShellEvent, ShellHandle, ShellInput, ShellOptions,
    SmolBackendConfig, render_shared_mount_template,
};

const DEFAULT_IMAGE: &str = "library/ubuntu:24.04";
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(500);
const MAX_RESUMABLE_STDIN_FRAME: usize = 65_536;

#[derive(Clone)]
pub(crate) struct SmolControl {
    cfg: SmolBackendConfig,
    client: Client,
}

impl SmolControl {
    pub(crate) fn new(mut cfg: SmolBackendConfig) -> Result<Self> {
        cfg.api_url = normalize_api_url(&cfg.api_url)?;
        cfg.default_image = cfg.default_image.trim().to_string();
        if cfg.default_image.is_empty() {
            cfg.default_image = DEFAULT_IMAGE.to_string();
        }
        if cfg.api_key.trim().is_empty() {
            return Err(SandboxError::InvalidConfig(
                "SMOL_CLOUD_TOKEN (or SMOL_API_KEY) is required when SandboxConfig.provider is Smol"
                    .to_string(),
            ));
        }
        Ok(Self {
            cfg,
            client: Client::builder()
                .user_agent("chevalier-smol/1")
                .build()
                .map_err(|error| SandboxError::InvalidConfig(error.to_string()))?,
        })
    }

    pub(crate) fn api_url(&self) -> &str {
        &self.cfg.api_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.cfg.api_url)
    }

    fn machine_url(&self, machine_id: &str, suffix: &str) -> String {
        self.url(&format!("/v1/machines/{machine_id}{suffix}"))
    }

    async fn send_raw(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<std::result::Result<reqwest::Response, (StatusCode, String)>> {
        let response = builder
            .bearer_auth(&self.cfg.api_key)
            .send()
            .await
            .map_err(|err| SandboxError::DaemonUnavailable(format!("smol cloud request: {err}")))?;
        if response.status().is_success() {
            return Ok(Ok(response));
        }
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Ok(Err((status, body)))
    }

    async fn send(&self, builder: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        match self.send_raw(builder).await? {
            Ok(response) => Ok(response),
            Err((status, body)) => Err(map_http_error(status, &body)),
        }
    }

    async fn send_empty(&self, builder: reqwest::RequestBuilder) -> Result<()> {
        let _ = self.send(builder).await?;
        Ok(())
    }

    pub(crate) async fn create_sandbox(
        &self,
        image: Option<String>,
        resources: Option<crate::ResourceLimits>,
        metadata: HashMap<String, String>,
        egress_allowlist: Option<Vec<String>>,
        _shared_mounts: &[SharedMount],
    ) -> Result<SmolMachine> {
        let reference = image
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| self.cfg.default_image.clone());
        let name = metadata
            .get(crate::META_SESSION_ID)
            .or_else(|| metadata.get("session_id"))
            .cloned()
            .unwrap_or_else(|| format!("nym-{}", Uuid::new_v4().simple()));
        let allowlist = egress_allowlist.or_else(|| self.cfg.egress_allowlist.clone());
        let network = Some(match allowlist.filter(|list| !list.is_empty()) {
            Some(cidrs) if cidrs.iter().all(|c| c.contains('/')) => SmolNetwork {
                mode: "allowCidrs".to_string(),
                cidrs: Some(cidrs),
            },
            Some(_) => {
                return Err(SandboxError::Unsupported(
                    "smol machines egress allowlist only supports CIDR ranges, not domain names"
                        .to_string(),
                ));
            }
            None => SmolNetwork {
                mode: "open".to_string(),
                cidrs: None,
            },
        });

        let machine: SmolMachine = if let Some(ckpt_id) = reference
            .strip_prefix("checkpoint:")
            .or_else(|| reference.starts_with("ckpt-").then_some(reference.as_str()))
        {
            let body = RestoreCheckpointBody {
                name: Some(sanitize_name(&name)),
                branchable: Some(self.cfg.branchable),
                start: Some(true),
                wait_ready: Some(true),
                labels: (!metadata.is_empty()).then_some(metadata),
                network,
            };
            let response = self
                .send(
                    self.client
                        .post(self.url(&format!("/v1/checkpoints/{ckpt_id}/restore")))
                        .json(&body),
                )
                .await?;
            decode_json(response, "restore smol checkpoint").await?
        } else {
            let source = if reference.starts_with("docker://") {
                SmolSource {
                    kind: "image".to_string(),
                    reference: reference.trim_start_matches("docker://").to_string(),
                }
            } else {
                SmolSource {
                    kind: "smolmachine".to_string(),
                    reference,
                }
            };
            let resources_body = build_resources(resources.as_ref(), &self.cfg);
            let body = CreateMachineBody {
                name: Some(sanitize_name(&name)),
                source,
                branchable: Some(self.cfg.branchable),
                start: Some(true),
                wait_ready: Some(true),
                auto_stop_seconds: self.cfg.auto_stop_secs,
                labels: (!metadata.is_empty()).then_some(metadata),
                resources: resources_body,
                network,
            };
            let response = self
                .send(self.client.post(self.url("/v1/machines")).json(&body))
                .await?;
            decode_json(response, "create smol machine").await?
        };
        if let Err(err) = self
            .ensure_configured_mounts(&machine.id, _shared_mounts)
            .await
        {
            let _ = self.delete_sandbox(&machine.id).await;
            return Err(err);
        }
        Ok(machine)
    }

    /// Launches any configured guest-side FUSE mounts (such as NymFS over HTTPS to Nym's
    /// VFS gateway) inside the Smol microVM. Credentials are passed via exec `env`, never argv.
    pub(crate) async fn ensure_configured_mounts(
        &self,
        machine_id: &str,
        shared_mounts: &[SharedMount],
    ) -> Result<()> {
        if shared_mounts.is_empty() || self.cfg.shared_mounts.is_empty() {
            return Ok(());
        }
        for shared in shared_mounts {
            let Some(template) = self
                .cfg
                .shared_mounts
                .get(&shared.mount_tag)
                .or_else(|| self.cfg.shared_mounts.get("*"))
            else {
                continue;
            };
            if template.command.is_empty() {
                continue;
            }
            let mount_path = if !template.path.trim().is_empty() {
                render_shared_mount_template(&template.path, shared, None)
            } else {
                shared.guest_path.clone()
            };
            let minted = self
                .cfg
                .mount_credentials
                .as_ref()
                .and_then(|minter| minter.mint(shared, machine_id));
            let render_val = |raw: &str| {
                let mut out = render_shared_mount_template(raw, shared, Some(&mount_path));
                if let Some(token) = minted.as_deref()
                    && out.contains(MOUNT_CREDENTIAL_PLACEHOLDER)
                {
                    out = out.replace(MOUNT_CREDENTIAL_PLACEHOLDER, token);
                }
                out
            };
            let mut env: HashMap<String, String> = template
                .env
                .iter()
                .map(|(k, v)| (k.clone(), render_val(v)))
                .collect();
            for (k, v) in &template.secrets {
                env.insert(k.clone(), render_val(v));
            }
            let cmd_line = template
                .command
                .iter()
                .map(|arg| {
                    shell_quote(&render_shared_mount_template(
                        arg,
                        shared,
                        Some(&mount_path),
                    ))
                })
                .collect::<Vec<_>>()
                .join(" ");
            let launch = format!(
                "mkdir -p {mp} && if ! mountpoint -q {mp} 2>/dev/null; then \
                   nohup {cmd_line} >/tmp/chevalier-mount-{tag}.log 2>&1 </dev/null & \
                   for i in $(seq 1 50); do mountpoint -q {mp} 2>/dev/null && exit 0; sleep 0.1; done; \
                   tail -n 20 /tmp/chevalier-mount-{tag}.log >&2; exit 1; \
                 fi",
                mp = shell_quote(&mount_path),
                tag = sanitize_name(&shared.mount_tag),
            );
            let res = self
                .exec_raw(
                    machine_id,
                    vec!["sh".into(), "-lc".into(), launch],
                    env,
                    None,
                    Some(30),
                )
                .await?;
            if res.exit_code != 0 {
                return Err(SandboxError::DaemonUnavailable(format!(
                    "smol mount '{}' failed (exit {}): {}",
                    shared.mount_tag, res.exit_code, res.stderr
                )));
            }
        }
        Ok(())
    }

    pub(crate) async fn get_sandbox(&self, machine_id: &str) -> Result<SmolMachine> {
        let response = self
            .send(self.client.get(self.machine_url(machine_id, "")))
            .await?;
        decode_json(response, "get smol machine").await
    }

    pub(crate) async fn ensure_running(&self, machine_id: &str) -> Result<()> {
        let deadline = Instant::now() + READY_WAIT_TIMEOUT;
        loop {
            let machine = self.get_sandbox(machine_id).await?;
            match machine.state.as_deref().unwrap_or("") {
                "started" | "running" => {
                    if machine.ready {
                        return Ok(());
                    }
                }
                "paused" => {
                    match self
                        .send_raw(self.client.post(self.machine_url(machine_id, "/resume")))
                        .await?
                    {
                        Ok(response) => {
                            if let Ok(resumed) =
                                decode_json::<SmolMachine>(response, "resume smol machine").await
                                && matches!(
                                    resumed.state.as_deref(),
                                    Some("started") | Some("running")
                                )
                                && resumed.ready
                            {
                                return Ok(());
                            }
                        }
                        Err((StatusCode::CONFLICT, body)) => {
                            // A freshly paused machine may still be finishing its durable checkpoint
                            // upload (409 "No durable saved execution is ready") or transitioning;
                            // retry until the deadline.
                            if Instant::now() >= deadline {
                                return Err(map_http_error(StatusCode::CONFLICT, &body));
                            }
                        }
                        Err((status, body)) => return Err(map_http_error(status, &body)),
                    }
                }
                "stopped" | "created" => {
                    match self
                        .send_raw(self.client.post(self.machine_url(machine_id, "/start")))
                        .await?
                    {
                        Ok(response) => {
                            if let Ok(started) =
                                decode_json::<SmolMachine>(response, "start smol machine").await
                                && matches!(
                                    started.state.as_deref(),
                                    Some("started") | Some("running")
                                )
                                && started.ready
                            {
                                return Ok(());
                            }
                        }
                        Err((StatusCode::CONFLICT, body)) => {
                            // Race with a pending/durable pause or concurrent start: re-read state
                            // on the next iteration so a paused machine routes through /resume.
                            if Instant::now() >= deadline {
                                return Err(map_http_error(StatusCode::CONFLICT, &body));
                            }
                        }
                        Err((status, body)) => return Err(map_http_error(status, &body)),
                    }
                }
                "pausing" | "starting" | "resuming" | "stopping" | "creating" => {}
                "error" => {
                    let detail = machine
                        .error
                        .as_deref()
                        .unwrap_or("machine entered error state");
                    return Err(SandboxError::DaemonUnavailable(format!(
                        "smol machine {machine_id} is in error state: {detail}"
                    )));
                }
                other => {
                    return Err(SandboxError::InvalidResponse(format!(
                        "smol machine {machine_id} cannot start from state {other}"
                    )));
                }
            }

            if Instant::now() >= deadline {
                return Err(SandboxError::DaemonUnavailable(format!(
                    "timed out waiting for smol machine {machine_id} to become ready (last state: {}, ready: {})",
                    machine.state.as_deref().unwrap_or("unknown"),
                    machine.ready
                )));
            }
            tokio::time::sleep(READY_POLL_INTERVAL).await;
        }
    }

    pub(crate) async fn vm_action(&self, machine_id: &str, action: SessionVmAction) -> Result<i32> {
        match action {
            SessionVmAction::Start | SessionVmAction::Resume => {
                self.ensure_running(machine_id).await?;
                Ok(VmState::Running as i32)
            }
            SessionVmAction::Pause => {
                let machine = self.get_sandbox(machine_id).await?;
                match machine.state.as_deref().unwrap_or("") {
                    "paused" | "pausing" => Ok(VmState::Paused as i32),
                    "stopped" | "stopping" | "created" => Ok(VmState::Stopped as i32),
                    _ => {
                        self.send_empty(self.client.post(self.machine_url(machine_id, "/pause")))
                            .await?;
                        Ok(VmState::Paused as i32)
                    }
                }
            }
            SessionVmAction::Stop => {
                let machine = self.get_sandbox(machine_id).await?;
                match machine.state.as_deref().unwrap_or("") {
                    "stopped" | "stopping" | "created" => Ok(VmState::Stopped as i32),
                    // Smol Cloud rejects POST /stop with 409 when a durable pause checkpoint
                    // exists; compute is already halted, so keep the paused state.
                    "paused" | "pausing" => Ok(VmState::Paused as i32),
                    _ => {
                        self.send_empty(self.client.post(self.machine_url(machine_id, "/stop")))
                            .await?;
                        Ok(VmState::Stopped as i32)
                    }
                }
            }
            SessionVmAction::Restart => {
                let machine = self.get_sandbox(machine_id).await?;
                if matches!(machine.state.as_deref(), Some("started") | Some("running")) {
                    let _ = self
                        .send_empty(self.client.post(self.machine_url(machine_id, "/stop")))
                        .await;
                }
                self.ensure_running(machine_id).await?;
                Ok(VmState::Running as i32)
            }
        }
    }

    pub(crate) async fn delete_sandbox(&self, machine_id: &str) -> Result<()> {
        match self
            .send_empty(self.client.delete(self.machine_url(machine_id, "")))
            .await
        {
            Ok(()) => Ok(()),
            Err(SandboxError::SessionNotFound(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn list_sessions(&self) -> Result<Vec<SessionInfo>> {
        let response = self.send(self.client.get(self.url("/v1/machines"))).await?;
        let text = response.text().await.map_err(|err| {
            SandboxError::InvalidResponse(format!("list smol machines read: {err}"))
        })?;
        let machines: Vec<SmolMachine> = if text.trim_start().starts_with('[') {
            serde_json::from_str(&text)
        } else {
            serde_json::from_str::<MachineListWrapper>(&text).map(|w| w.machines)
        }
        .map_err(|err| {
            SandboxError::InvalidResponse(format!("list smol machines decode: {err}"))
        })?;

        Ok(machines.into_iter().map(|m| m.session_info()).collect())
    }

    pub(crate) async fn read_file(&self, machine_id: &str, path: &str) -> Result<Vec<u8>> {
        let encoded = encode_file_path(path);
        let response = self
            .send(
                self.client
                    .get(self.machine_url(machine_id, &format!("/files/{encoded}"))),
            )
            .await?;
        response
            .bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|err| SandboxError::InvalidResponse(format!("smol read_file: {err}")))
    }

    pub(crate) async fn write_file(
        &self,
        machine_id: &str,
        path: &str,
        data: Vec<u8>,
    ) -> Result<()> {
        let encoded = encode_file_path(path);
        self.send_empty(
            self.client
                .put(self.machine_url(machine_id, &format!("/files/{encoded}")))
                .body(data),
        )
        .await
    }

    pub(crate) async fn list_dir(
        &self,
        machine_id: &str,
        path: &str,
    ) -> Result<Vec<DirectoryEntry>> {
        let quoted = shell_quote(path);
        let script = format!(
            "for f in {quoted}/* {quoted}/.*; do \
               [ -e \"$f\" ] || [ -L \"$f\" ] || continue; \
               b=$(basename \"$f\"); \
               [ \"$b\" = \".\" ] || [ \"$b\" = \"..\" ] && continue; \
               if [ -L \"$f\" ]; then t=l; elif [ -d \"$f\" ]; then t=d; else t=f; fi; \
               printf '%s\\t%s\\n' \"$t\" \"$b\"; \
             done"
        );
        let res = self
            .exec_raw(
                machine_id,
                vec!["sh".into(), "-lc".into(), script],
                HashMap::new(),
                None,
                Some(30),
            )
            .await?;
        let mut entries = Vec::new();
        for line in res.stdout.lines() {
            if let Some((kind, name)) = line.split_once('\t') {
                entries.push(DirectoryEntry {
                    name: name.to_string(),
                    is_dir: kind == "d",
                    is_symlink: kind == "l",
                });
            }
        }
        Ok(entries)
    }

    pub(crate) async fn delete_path(&self, machine_id: &str, path: &str) -> Result<()> {
        let quoted = shell_quote(path);
        let res = self
            .exec_raw(
                machine_id,
                vec!["sh".into(), "-lc".into(), format!("rm -rf -- {quoted}")],
                HashMap::new(),
                None,
                Some(30),
            )
            .await?;
        if res.exit_code != 0 {
            return Err(SandboxError::DaemonUnavailable(format!(
                "smol delete_path failed (exit {}): {}",
                res.exit_code, res.stderr
            )));
        }
        Ok(())
    }

    async fn exec_raw(
        &self,
        machine_id: &str,
        command: Vec<String>,
        env: HashMap<String, String>,
        cwd: Option<String>,
        timeout_secs: Option<u64>,
    ) -> Result<SmolExecResponse> {
        let body = SmolExecBody {
            command,
            cwd,
            env: (!env.is_empty()).then_some(env),
            timeout_seconds: timeout_secs.or(Some(self.cfg.timeout_secs)),
            background: None,
        };
        let response = match self
            .send_raw(
                self.client
                    .post(self.machine_url(machine_id, "/exec"))
                    .json(&body),
            )
            .await?
        {
            Ok(resp) => resp,
            Err((StatusCode::CONFLICT, _)) => {
                // Machine may have been paused/stopped since attach; bring it back once and retry.
                self.ensure_running(machine_id).await?;
                self.send(
                    self.client
                        .post(self.machine_url(machine_id, "/exec"))
                        .json(&body),
                )
                .await?
            }
            Err((status, body)) => return Err(map_http_error(status, &body)),
        };
        decode_json(response, "exec on smol machine").await
    }

    pub(crate) async fn exec(
        &self,
        machine_id: &str,
        command: &str,
        opts: ExecOptions,
    ) -> Result<ExecHandle> {
        let shell = opts.shell.unwrap_or_else(|| "/bin/sh".to_string());
        let argv = vec![shell, "-lc".to_string(), command.to_string()];
        let env = opts.env;
        let timeout_secs = opts.timeout_secs.and_then(|v| u64::try_from(v).ok());
        let (input_tx, _input_rx) = mpsc::channel::<ExecInput>(16);
        let (event_tx, event_rx) = mpsc::channel::<Result<ExecEvent>>(16);
        let control = self.clone();
        let mid = machine_id.to_string();

        tokio::spawn(async move {
            match control.exec_raw(&mid, argv, env, None, timeout_secs).await {
                Ok(res) => {
                    let stdout = res.stdout_bytes();
                    if !stdout.is_empty() {
                        let _ = event_tx.send(Ok(ExecEvent::Stdout(stdout))).await;
                    }
                    let stderr = res.stderr_bytes();
                    if !stderr.is_empty() {
                        let _ = event_tx.send(Ok(ExecEvent::Stderr(stderr))).await;
                    }
                    let _ = event_tx.send(Ok(ExecEvent::Exit(res.exit_code))).await;
                }
                Err(err) => {
                    let _ = event_tx.send(Err(err)).await;
                }
            }
        });

        Ok(ExecHandle {
            input: input_tx.into(),
            events: Box::pin(ReceiverStream::new(event_rx)),
        })
    }

    pub(crate) async fn shell(&self, machine_id: &str, opts: ShellOptions) -> Result<ShellHandle> {
        let program = opts.shell.unwrap_or_else(|| "/bin/sh".to_string());
        let mut command = Vec::with_capacity(1 + opts.args.len());
        command.push(program);
        command.extend(opts.args);

        let body = SmolResumableExecBody {
            command,
            cwd: opts.cwd.filter(|cwd| !cwd.trim().is_empty()),
            env: (!opts.env.is_empty()).then_some(opts.env),
            tty: true,
            interactive: true,
            cols: opts.cols,
            rows: opts.rows,
            wait_seconds: 0,
        };
        let response = match self
            .send_raw(
                self.client
                    .post(self.machine_url(machine_id, "/execs"))
                    .json(&body),
            )
            .await?
        {
            Ok(resp) => resp,
            Err((StatusCode::CONFLICT, _)) => {
                self.ensure_running(machine_id).await?;
                self.send(
                    self.client
                        .post(self.machine_url(machine_id, "/execs"))
                        .json(&body),
                )
                .await?
            }
            Err((status, err_body)) => return Err(map_http_error(status, &err_body)),
        };
        let created: SmolResumableExec = decode_json(response, "create smol pty exec").await?;
        let exec_id = created.exec_id.clone();

        let (input_tx, mut input_rx) = mpsc::channel::<ShellInput>(64);
        let (event_tx, event_rx) = mpsc::channel::<Result<ShellEvent>>(128);

        let initial_chunks: Vec<Vec<u8>> = created
            .output
            .iter()
            .filter_map(|chunk| {
                base64::engine::general_purpose::STANDARD
                    .decode(&chunk.data)
                    .ok()
                    .filter(|bytes| !bytes.is_empty())
            })
            .collect();

        if created.done {
            let exit_code = created
                .exit_code
                .unwrap_or_else(|| if created.error.is_some() { 1 } else { 0 });
            let cleanup_control = self.clone();
            let cleanup_mid = machine_id.to_string();
            let cleanup_eid = exec_id;
            tokio::spawn(async move {
                for bytes in initial_chunks {
                    if event_tx.send(Ok(ShellEvent::Output(bytes))).await.is_err() {
                        break;
                    }
                }
                let _ = event_tx.send(Ok(ShellEvent::Exit(exit_code))).await;
                let _ = cleanup_control
                    .delete_resumable_exec(&cleanup_mid, &cleanup_eid)
                    .await;
            });
            return Ok(ShellHandle {
                input: input_tx,
                events: Box::pin(ReceiverStream::new(event_rx)),
            });
        }

        let ws_url = format!(
            "{}/v1/machines/{}/execs/{}/attach?after={}",
            websocket_api_url(&self.cfg.api_url),
            urlencoding::encode(machine_id),
            urlencoding::encode(&exec_id),
            created.next
        );
        let mut request = ws_url
            .as_str()
            .into_client_request()
            .map_err(|err| SandboxError::InvalidEndpoint(format!("smol pty url: {err}")))?;
        request.headers_mut().insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", self.cfg.api_key)
                .parse()
                .map_err(|err| SandboxError::InvalidConfig(format!("smol auth header: {err}")))?,
        );
        let (mut ws, ws_resp) = match connect_async(request).await {
            Ok(connected) => connected,
            Err(err) => {
                let _ = self.delete_resumable_exec(machine_id, &exec_id).await;
                return Err(SandboxError::DaemonUnavailable(format!(
                    "smol pty websocket connect: {err}"
                )));
            }
        };
        if ws_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let _ = self.delete_resumable_exec(machine_id, &exec_id).await;
            return Err(SandboxError::InvalidResponse(format!(
                "smol pty websocket returned {}",
                ws_resp.status()
            )));
        }

        let cleanup_control = self.clone();
        let cleanup_mid = machine_id.to_string();
        let cleanup_eid = exec_id;

        tokio::spawn(async move {
            for bytes in initial_chunks {
                if event_tx.send(Ok(ShellEvent::Output(bytes))).await.is_err() {
                    let _ = ws.close(None).await;
                    let _ = cleanup_control
                        .delete_resumable_exec(&cleanup_mid, &cleanup_eid)
                        .await;
                    return;
                }
            }

            let mut seq: u64 = 0;
            loop {
                tokio::select! {
                    maybe_input = input_rx.recv() => {
                        match maybe_input {
                            Some(ShellInput::Data(data)) => {
                                if data.is_empty() {
                                    continue;
                                }
                                let mut send_failed = false;
                                for chunk in data.chunks(MAX_RESUMABLE_STDIN_FRAME) {
                                    seq = seq.saturating_add(1);
                                    let mut buf = Vec::with_capacity(8 + chunk.len());
                                    buf.extend_from_slice(&seq.to_be_bytes());
                                    buf.extend_from_slice(chunk);
                                    if ws.send(Message::Binary(Bytes::from(buf))).await.is_err() {
                                        send_failed = true;
                                        break;
                                    }
                                }
                                if send_failed {
                                    break;
                                }
                            }
                            Some(ShellInput::Resize { cols, rows }) => {
                                let msg = serde_json::json!({
                                    "type": "resize",
                                    "cols": cols,
                                    "rows": rows,
                                })
                                .to_string();
                                if ws.send(Message::Text(msg.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(ShellInput::Eof) => {
                                seq = seq.saturating_add(1);
                                let msg = serde_json::json!({
                                    "type": "eof",
                                    "seq": seq,
                                })
                                .to_string();
                                if ws.send(Message::Text(msg.into())).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = ws
                                    .send(Message::Text(r#"{"type":"terminate"}"#.into()))
                                    .await;
                                let _ = ws.close(None).await;
                                break;
                            }
                        }
                    }
                    maybe_frame = ws.next() => {
                        match maybe_frame {
                            Some(Ok(Message::Binary(data))) => {
                                if data.len() < 9 {
                                    continue;
                                }
                                let mut offset_bytes = [0u8; 8];
                                offset_bytes.copy_from_slice(&data[1..9]);
                                let offset = u64::from_be_bytes(offset_bytes);
                                let payload = &data[9..];
                                let next_offset = offset.saturating_add(payload.len() as u64);
                                if !payload.is_empty()
                                    && event_tx
                                        .send(Ok(ShellEvent::Output(payload.to_vec())))
                                        .await
                                        .is_err()
                                {
                                    let _ = ws
                                        .send(Message::Text(r#"{"type":"terminate"}"#.into()))
                                        .await;
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                let ack = serde_json::json!({
                                    "type": "ack",
                                    "offset": next_offset,
                                })
                                .to_string();
                                if ws.send(Message::Text(ack.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Text(text))) => {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
                                    && val.get("type").and_then(|v| v.as_str()) == Some("exit")
                                {
                                    let code = val
                                        .get("exitCode")
                                        .and_then(|v| v.as_i64())
                                        .map(|v| v as i32)
                                        .unwrap_or_else(|| {
                                            if val.get("error").and_then(|v| v.as_str()).is_some() {
                                                1
                                            } else {
                                                0
                                            }
                                        });
                                    let _ = event_tx.send(Ok(ShellEvent::Exit(code))).await;
                                    let _ = ws.close(None).await;
                                    break;
                                }
                            }
                            Some(Ok(Message::Ping(payload))) => {
                                if ws.send(Message::Pong(payload)).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                            Some(Ok(Message::Close(_))) | None => break,
                            Some(Err(err)) => {
                                let _ = event_tx
                                    .send(Err(SandboxError::DaemonUnavailable(format!(
                                        "smol pty websocket: {err}"
                                    ))))
                                    .await;
                                break;
                            }
                        }
                    }
                }
            }

            let _ = cleanup_control
                .delete_resumable_exec(&cleanup_mid, &cleanup_eid)
                .await;
        });

        Ok(ShellHandle {
            input: input_tx,
            events: Box::pin(ReceiverStream::new(event_rx)),
        })
    }

    async fn delete_resumable_exec(&self, machine_id: &str, exec_id: &str) -> Result<()> {
        match self
            .send_empty(self.client.delete(self.machine_url(
                machine_id,
                &format!("/execs/{}", urlencoding::encode(exec_id)),
            )))
            .await
        {
            Ok(()) | Err(SandboxError::SessionNotFound(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn create_checkpoint(
        &self,
        machine_id: &str,
        _name: &str,
    ) -> Result<SmolCheckpoint> {
        let response = self
            .send(
                self.client
                    .post(self.machine_url(machine_id, "/checkpoints")),
            )
            .await?;
        decode_json(response, "create smol checkpoint").await
    }

    pub(crate) async fn create_from_checkpoint(
        &self,
        checkpoint_id: &str,
        metadata: HashMap<String, String>,
        egress_allowlist: Option<Vec<String>>,
        shared_mounts: &[SharedMount],
    ) -> Result<SmolMachine> {
        self.create_sandbox(
            Some(format!("checkpoint:{checkpoint_id}")),
            None,
            metadata,
            egress_allowlist,
            shared_mounts,
        )
        .await
    }

    pub(crate) async fn fork(
        &self,
        sandbox: Sandbox,
        parent: &Session,
        opts: ForkOptions,
    ) -> Result<ForkResult> {
        let fork_name = opts
            .child_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .map(sanitize_name)
            .unwrap_or_else(|| format!("nym-fork-{}", Uuid::new_v4().simple()));
        let body = SmolForkBody {
            name: fork_name,
            branchable: Some(self.cfg.branchable),
            labels: (!opts.child_metadata.is_empty()).then_some(opts.child_metadata),
        };
        let response = self
            .send(
                self.client
                    .post(self.machine_url(parent.vm_id(), "/fork"))
                    .json(&body),
            )
            .await?;
        let child: SmolMachine = decode_json(response, "fork smol machine").await?;
        let child_session_id = child.id.clone();
        let fork_id = child
            .root_checkpoint_id
            .clone()
            .unwrap_or_else(|| child.id.clone());
        let session = Session::new_with_backend(
            sandbox,
            child_session_id.clone(),
            child.id,
            self.api_url().to_string(),
            None,
            parent.shared_mounts.as_ref().clone(),
        );
        Ok(ForkResult {
            parent_session_id: parent.session_id().to_string(),
            child_session_id,
            fork_id,
            child: session,
        })
    }

    pub(crate) async fn preview_url(&self, machine_id: &str, guest_port: u16) -> Result<String> {
        let response = self
            .send(
                self.client
                    .post(self.machine_url(machine_id, "/port-links")),
            )
            .await?;
        let links: SmolPortLinks = decode_json(response, "smol port-links").await?;
        let port_key = guest_port.to_string();
        if let Some(url) = links.urls.get(&port_key) {
            return Ok(url.clone());
        }
        Err(SandboxError::Unsupported(format!(
            "Smol Machines did not return a port link for guest port {guest_port}"
        )))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmolMachine {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub parent_machine_id: Option<String>,
    #[serde(default)]
    pub root_checkpoint_id: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
}

impl SmolMachine {
    pub(crate) fn proto_state(&self) -> i32 {
        match self.state.as_deref().unwrap_or("") {
            "started" | "running" | "starting" | "resuming" => VmState::Running as i32,
            "paused" | "pausing" => VmState::Paused as i32,
            "stopped" | "stopping" | "created" => VmState::Stopped as i32,
            _ => VmState::Unspecified as i32,
        }
    }

    pub(crate) fn session_info(&self) -> crate::SessionInfo {
        crate::SessionInfo {
            session_id: self
                .labels
                .get(crate::META_SESSION_ID)
                .or_else(|| self.labels.get("session_id"))
                .cloned()
                .unwrap_or_else(|| self.id.clone()),
            vm_id: self.id.clone(),
            name: self.name.clone().unwrap_or_else(|| self.id.clone()),
            state: self.proto_state(),
            parent_session_id: self
                .labels
                .get("chevalier.parent_session_id")
                .cloned()
                .or_else(|| self.parent_machine_id.clone()),
            fork_id: self
                .labels
                .get("chevalier.fork_id")
                .cloned()
                .or_else(|| self.root_checkpoint_id.clone()),
            metadata: self.labels.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct MachineListWrapper {
    #[serde(default)]
    machines: Vec<SmolMachine>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolSource {
    #[serde(rename = "type")]
    kind: String,
    reference: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolNetwork {
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cidrs: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolResources {
    #[serde(skip_serializing_if = "Option::is_none")]
    cpus: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_mb: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk_gb: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreCheckpointBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branchable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_ready: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<SmolNetwork>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateMachineBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    source: SmolSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    branchable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_ready: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_stop_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resources: Option<SmolResources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<SmolNetwork>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolExecBody {
    command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    background: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolExecResponse {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stdout_b64: Option<String>,
    #[serde(default)]
    stderr: String,
    #[serde(default)]
    stderr_b64: Option<String>,
    #[serde(default)]
    exit_code: i32,
}

impl SmolExecResponse {
    fn stdout_bytes(&self) -> Vec<u8> {
        self.stdout_b64
            .as_deref()
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .unwrap_or_else(|| self.stdout.as_bytes().to_vec())
    }

    fn stderr_bytes(&self) -> Vec<u8> {
        self.stderr_b64
            .as_deref()
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .unwrap_or_else(|| self.stderr.as_bytes().to_vec())
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolResumableExecBody {
    command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<HashMap<String, String>>,
    tty: bool,
    interactive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cols: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rows: Option<u16>,
    wait_seconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolResumableExecChunk {
    data: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolResumableExec {
    exec_id: String,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    next: u64,
    #[serde(default)]
    output: Vec<SmolResumableExecChunk>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SmolForkBody {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    branchable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SmolCheckpoint {
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmolPortLinks {
    #[serde(default)]
    urls: HashMap<String, String>,
}

fn build_resources(
    limits: Option<&crate::ResourceLimits>,
    cfg: &SmolBackendConfig,
) -> Option<SmolResources> {
    let cpus = limits
        .and_then(|l| u32::try_from(l.vcpu).ok().filter(|v| *v > 0))
        .or(cfg.default_cpu_count);
    let memory_mb = limits
        .and_then(|l| u32::try_from(l.memory_mb).ok().filter(|v| *v > 0))
        .or(cfg.default_memory_mb);
    let disk_gb = limits
        .and_then(|l| u32::try_from(l.disk_gb).ok().filter(|v| *v > 0))
        .or_else(|| {
            cfg.default_disk_mb
                .filter(|&mb| mb > 0)
                .map(|mb| mb.div_ceil(1024))
        });
    if cpus.is_none() && memory_mb.is_none() && disk_gb.is_none() {
        None
    } else {
        Some(SmolResources {
            cpus,
            memory_mb,
            disk_gb,
        })
    }
}

fn normalize_api_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidConfig(
            "SMOL_API_URL cannot be empty".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn websocket_api_url(api_url: &str) -> String {
    let base = api_url.trim_end_matches('/');
    if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("wss://{base}")
    }
}

fn encode_file_path(path: &str) -> String {
    path.trim_start_matches('/')
        .split('/')
        .map(|segment| {
            let mut out = String::with_capacity(segment.len());
            for byte in segment.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    out.push(byte as char);
                } else {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn sanitize_name(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.len() > 48 {
        out.truncate(48);
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("nym-{}", Uuid::new_v4().simple())
    } else {
        trimmed
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

async fn decode_json<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    context: &str,
) -> Result<T> {
    let text = response
        .text()
        .await
        .map_err(|err| SandboxError::InvalidResponse(format!("{context}: read body: {err}")))?;
    serde_json::from_str(&text).map_err(|err| {
        SandboxError::InvalidResponse(format!("{context}: decode json: {err}: {text}"))
    })
}

fn map_http_error(status: StatusCode, body: &str) -> SandboxError {
    let msg = format!("smol cloud HTTP {}: {}", status.as_u16(), body.trim());
    match status {
        StatusCode::NOT_FOUND => SandboxError::SessionNotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            SandboxError::InvalidConfig(msg)
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => SandboxError::InvalidConfig(msg),
        _ => SandboxError::DaemonUnavailable(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_name_handles_uuids_and_symbols() {
        assert_eq!(sanitize_name("Nym/Session:123"), "nym-session-123");
        assert!(!sanitize_name("///").is_empty());
    }

    #[test]
    fn encode_file_path_percent_encodes_reserved_chars_per_segment() {
        assert_eq!(
            encode_file_path("/tmp/my file?a=1#frag%20.txt"),
            "tmp/my%20file%3Fa%3D1%23frag%2520.txt"
        );
    }

    #[test]
    fn machine_state_maps_to_proto_vm_state() {
        let m = SmolMachine {
            id: "mach-1".into(),
            name: None,
            state: Some("started".into()),
            ready: true,
            error: None,
            parent_machine_id: None,
            root_checkpoint_id: None,
            labels: HashMap::new(),
        };
        assert_eq!(m.proto_state(), VmState::Running as i32);

        let pausing = SmolMachine {
            state: Some("pausing".into()),
            ready: false,
            ..m.clone()
        };
        assert_eq!(pausing.proto_state(), VmState::Paused as i32);

        let mut labeled = m.clone();
        labeled
            .labels
            .insert(crate::META_SESSION_ID.into(), "nym-sess-1".into());
        assert_eq!(labeled.session_info().session_id, "nym-sess-1");
    }

    #[test]
    fn resources_serialize_with_smol_openapi_keys() {
        let res = SmolResources {
            cpus: Some(2),
            memory_mb: Some(4096),
            disk_gb: Some(20),
        };
        let value = serde_json::to_value(&res).expect("serialize resources");
        assert_eq!(value["cpus"], 2);
        assert_eq!(value["memoryMb"], 4096);
        assert_eq!(value["diskGb"], 20);
    }

    #[test]
    fn exec_response_prefers_untruncated_base64_streams() {
        let resp: SmolExecResponse = serde_json::from_str(
            r#"{"stdout":"trunc","stdoutB64":"ZnVsbC1vdXRwdXQ=","stderr":"e","stderrB64":"ZXJy","exitCode":0}"#,
        )
        .expect("decode exec response");
        assert_eq!(resp.stdout_bytes(), b"full-output");
        assert_eq!(resp.stderr_bytes(), b"err");
    }

    #[tokio::test]
    async fn ensure_running_uses_resume_for_paused_and_waits_for_ready() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let get_count = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        let get_srv = get_count.clone();

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                calls_srv.lock().await.push(first_line.clone());

                let (status, body) = if first_line.starts_with("GET /v1/machines/mach-1 ") {
                    let idx = get_srv.fetch_add(1, Ordering::SeqCst);
                    match idx {
                        0 => (
                            "200 OK",
                            r#"{"id":"mach-1","state":"pausing","ready":false}"#,
                        ),
                        1 => (
                            "200 OK",
                            r#"{"id":"mach-1","state":"paused","ready":false}"#,
                        ),
                        2 => (
                            "200 OK",
                            r#"{"id":"mach-1","state":"started","ready":false}"#,
                        ),
                        _ => (
                            "200 OK",
                            r#"{"id":"mach-1","state":"started","ready":true}"#,
                        ),
                    }
                } else if first_line.starts_with("POST /v1/machines/mach-1/resume ") {
                    (
                        "200 OK",
                        r#"{"id":"mach-1","state":"started","ready":false}"#,
                    )
                } else {
                    (
                        "409 Conflict",
                        r#"{"code":"conflict","detail":"unexpected route"}"#,
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.expect("write");
            }
        });

        let cfg = SmolBackendConfig {
            api_url: format!("http://{addr}"),
            api_key: "smk_test".into(),
            ..SmolBackendConfig::default()
        };
        let control = SmolControl::new(cfg).expect("control");
        control
            .ensure_running("mach-1")
            .await
            .expect("ensure_running should resume and wait for ready");
        server.await.expect("server");

        let recorded = calls.lock().await.clone();
        assert!(
            recorded
                .iter()
                .any(|c| c.starts_with("POST /v1/machines/mach-1/resume ")),
            "expected /resume call, got {recorded:?}"
        );
        assert!(
            !recorded
                .iter()
                .any(|c| c.starts_with("POST /v1/machines/mach-1/start ")),
            "must not call /start on paused machine, got {recorded:?}"
        );
    }

    #[tokio::test]
    async fn shell_streams_pty_over_resumable_exec_websocket() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_tungstenite::accept_hdr_async;
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let deleted = Arc::new(tokio::sync::Mutex::new(false));
        let deleted_srv = deleted.clone();

        let server = tokio::spawn(async move {
            // 1) POST /v1/machines/mach-1/execs
            let (mut stream, _) = listener.accept().await.expect("accept create");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.expect("read create");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /v1/machines/mach-1/execs "));
            assert!(req.contains("\"tty\":true"));
            assert!(req.contains("\"interactive\":true"));
            let body = r#"{"execId":"exec-42","state":"running","done":false,"output":[],"next":0,"start":0,"end":0,"stdinApplied":0,"tty":true,"interactive":true,"createdAt":1}"#;
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write 201");
            drop(stream);

            // 2) WS GET /v1/machines/mach-1/execs/exec-42/attach?after=0
            let (ws_stream, _) = listener.accept().await.expect("accept ws");
            let mut ws = accept_hdr_async(ws_stream, |req: &Request, resp: Response| {
                assert_eq!(
                    req.uri().path_and_query().unwrap().as_str(),
                    "/v1/machines/mach-1/execs/exec-42/attach?after=0"
                );
                assert_eq!(
                    req.headers().get("authorization").unwrap(),
                    "Bearer smk_test"
                );
                Ok(resp)
            })
            .await
            .expect("ws accept");

            ws.send(Message::Text(
                r#"{"type":"hello","next":0,"stdinApplied":0}"#.into(),
            ))
            .await
            .expect("hello");

            // Expect binary stdin frame seq=1 with b"hi\n"
            let stdin_frame = ws.next().await.expect("stdin").expect("stdin ok");
            let Message::Binary(data) = stdin_frame else {
                panic!("expected binary stdin frame, got {stdin_frame:?}");
            };
            assert_eq!(&data[..8], &1u64.to_be_bytes());
            assert_eq!(&data[8..], b"hi\n");

            // Expect resize frame
            let resize_frame = ws.next().await.expect("resize").expect("resize ok");
            let Message::Text(resize_txt) = resize_frame else {
                panic!("expected resize text frame");
            };
            let resize_val: serde_json::Value = serde_json::from_str(&resize_txt).unwrap();
            assert_eq!(resize_val["type"], "resize");
            assert_eq!(resize_val["cols"], 120);
            assert_eq!(resize_val["rows"], 40);

            // Send binary stdout frame stream=1, offset=0, payload=b"hello\r\n"
            let mut out = Vec::with_capacity(9 + 7);
            out.push(1u8);
            out.extend_from_slice(&0u64.to_be_bytes());
            out.extend_from_slice(b"hello\r\n");
            ws.send(Message::Binary(Bytes::from(out)))
                .await
                .expect("send stdout");

            // Expect ack offset=7
            let ack_frame = ws.next().await.expect("ack").expect("ack ok");
            let Message::Text(ack_txt) = ack_frame else {
                panic!("expected ack text frame");
            };
            let ack_val: serde_json::Value = serde_json::from_str(&ack_txt).unwrap();
            assert_eq!(ack_val["type"], "ack");
            assert_eq!(ack_val["offset"], 7);

            // Send exit frame
            ws.send(Message::Text(r#"{"type":"exit","exitCode":0}"#.into()))
                .await
                .expect("send exit");
            let _ = ws.close(None).await;

            // 3) DELETE /v1/machines/mach-1/execs/exec-42
            let (mut del_stream, _) = listener.accept().await.expect("accept delete");
            let mut del_buf = [0u8; 4096];
            let dn = del_stream.read(&mut del_buf).await.expect("read delete");
            let del_req = String::from_utf8_lossy(&del_buf[..dn]);
            assert!(del_req.starts_with("DELETE /v1/machines/mach-1/execs/exec-42 "));
            del_stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("write 204");
            *deleted_srv.lock().await = true;
        });

        let cfg = SmolBackendConfig {
            api_url: format!("http://{addr}"),
            api_key: "smk_test".into(),
            ..SmolBackendConfig::default()
        };
        let control = SmolControl::new(cfg).expect("control");
        let mut handle = control
            .shell(
                "mach-1",
                ShellOptions {
                    shell: Some("/bin/sh".into()),
                    args: vec!["-i".into()],
                    env: HashMap::new(),
                    cwd: Some("/root".into()),
                    cols: Some(80),
                    rows: Some(24),
                },
            )
            .await
            .expect("open smol shell");

        handle
            .input
            .send(ShellInput::Data(b"hi\n".to_vec()))
            .await
            .expect("send stdin");
        handle
            .input
            .send(ShellInput::Resize {
                cols: 120,
                rows: 40,
            })
            .await
            .expect("send resize");

        let ev1 = handle.events.next().await.expect("output").expect("ok");
        match ev1 {
            ShellEvent::Output(bytes) => assert_eq!(bytes, b"hello\r\n"),
            other => panic!("expected Output, got {other:?}"),
        }
        let ev2 = handle.events.next().await.expect("exit").expect("ok");
        match ev2 {
            ShellEvent::Exit(code) => assert_eq!(code, 0),
            other => panic!("expected Exit(0), got {other:?}"),
        }

        server.await.expect("server");
        assert!(*deleted.lock().await);
    }

    #[tokio::test]
    #[ignore = "live smol cloud test; run with SMOL_CLOUD_TOKEN set"]
    async fn live_smol_create_exec_fork_delete() {
        let cfg = SmolBackendConfig::from_env().expect("SMOL_CLOUD_TOKEN must be set");
        let control = SmolControl::new(cfg).expect("smol control");
        let mut labels = HashMap::new();
        labels.insert(
            "session_id".into(),
            format!("test-{}", Uuid::new_v4().simple()),
        );
        let created = control
            .create_sandbox(
                Some("library/alpine:latest".into()),
                None,
                labels,
                None,
                &[],
            )
            .await
            .expect("create smol machine");

        // Write a file in parent, verify exec, then live CoW fork and diverge.
        let write_res = control
            .exec_raw(
                &created.id,
                vec![
                    "sh".into(),
                    "-lc".into(),
                    "echo parent-state > /tmp/state.txt && cat /tmp/state.txt".into(),
                ],
                HashMap::new(),
                None,
                Some(30),
            )
            .await
            .expect("exec write on parent");
        assert_eq!(write_res.exit_code, 0);
        assert!(write_res.stdout.contains("parent-state"));

        // Live CoW fork
        let fork_body = SmolForkBody {
            name: format!("test-fork-{}", Uuid::new_v4().simple()),
            branchable: Some(true),
            labels: None,
        };
        let fork_resp = control
            .send(
                control
                    .client
                    .post(control.machine_url(&created.id, "/fork"))
                    .json(&fork_body),
            )
            .await
            .expect("fork smol machine");
        let forked: SmolMachine = decode_json(fork_resp, "fork test")
            .await
            .expect("decode fork");

        // Fork sees parent's file, mutates it independently, parent stays untouched.
        let fork_res = control
            .exec_raw(
                &forked.id,
                vec![
                    "sh".into(),
                    "-lc".into(),
                    "cat /tmp/state.txt && echo fork-state > /tmp/state.txt".into(),
                ],
                HashMap::new(),
                None,
                Some(30),
            )
            .await
            .expect("exec on fork");
        assert_eq!(fork_res.exit_code, 0);
        assert!(fork_res.stdout.contains("parent-state"));

        let parent_check = control
            .exec_raw(
                &created.id,
                vec!["sh".into(), "-lc".into(), "cat /tmp/state.txt".into()],
                HashMap::new(),
                None,
                Some(30),
            )
            .await
            .expect("re-check parent");
        assert_eq!(parent_check.stdout.trim(), "parent-state");

        control
            .delete_sandbox(&forked.id)
            .await
            .expect("delete fork");
        control
            .delete_sandbox(&created.id)
            .await
            .expect("delete parent");
    }
}
