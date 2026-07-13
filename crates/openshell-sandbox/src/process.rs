// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process management and signal handling.

use crate::child_env;
#[cfg(target_os = "linux")]
use crate::managed_children;
use crate::sandbox;
#[cfg(target_os = "linux")]
use miette::WrapErr;
use miette::{IntoDiagnostic, Result};
use nix::sys::signal::{self, Signal};
use nix::unistd::{Pid, User};
use openshell_core::policy::SandboxPolicy;
use std::collections::HashMap;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tracing::debug;

// `libc::TIOCSCTTY` and the request parameter accepted by `ioctl` vary across
// glibc, musl, and BSD targets. The conversion is a no-op on some targets but
// is required on others.
#[cfg(unix)]
#[allow(unsafe_code, clippy::useless_conversion)]
fn set_controlling_tty(fd: libc::c_int) -> std::io::Result<()> {
    // SAFETY: fd is the slave PTY of a pre-exec child that already ran
    // setsid; argument zero requests ownership without stealing the
    // terminal from another session.
    if unsafe { libc::ioctl(fd, libc::TIOCSCTTY.into(), 0) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Resolved process workspace and its child-environment semantics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedWorkspace {
    root: Option<String>,
    use_as_home: bool,
}

impl ResolvedWorkspace {
    #[must_use]
    pub fn new(root: Option<String>, use_as_home: bool) -> Self {
        Self { root, use_as_home }
    }

    #[must_use]
    pub fn root(&self) -> Option<&str> {
        self.root.as_deref()
    }

    #[must_use]
    pub fn owned_root(&self) -> Option<String> {
        self.root.clone()
    }

    #[must_use]
    pub fn home(&self) -> Option<&str> {
        self.use_as_home.then(|| self.root()).flatten()
    }
}

/// The sandbox launcher as the acting process of the Process Activity events it emits.
pub(crate) fn ocsf_launcher_process() -> openshell_ocsf::Process {
    openshell_ocsf::Process::new("openshell-sandbox", i64::from(std::process::id()))
}

impl ProcessEnforcementMode {
    #[must_use]
    pub const fn uses_privileged_process_setup(self) -> bool {
        matches!(self, Self::Full)
    }

    #[must_use]
    pub const fn enforces_child_sandbox(self) -> bool {
        matches!(self, Self::Full | Self::NetworkOnly)
    }
}

/// Whether Full-mode spawn should `drop_privileges` in `pre_exec` before exec.
///
/// Returns false when [`openshell_core::sandbox_env::DEFER_PRIVILEGE_DROP`] is
/// `"1"` so the entrypoint can start as root (seal, then self-drop). SSH
/// session spawns do not consult this helper.
#[must_use]
pub fn should_drop_privileges_before_exec() -> bool {
    match std::env::var(openshell_core::sandbox_env::DEFER_PRIVILEGE_DROP) {
        Ok(v) if v == "1" => false,
        _ => true,
    }
}
#[cfg(target_os = "linux")]
pub(crate) fn prepare_child_sandbox(
    policy: &SandboxPolicy,
    workdir: Option<&str>,
    runtime_read_only: &[PathBuf],
) -> Result<Option<sandbox::linux::PreparedSandbox>> {
    let effective_policy = policy_with_runtime_read_only(policy, runtime_read_only);
    let prepared = sandbox::linux::prepare_capability_free(&effective_policy, workdir)?;
    Ok(Some(prepared))
}

#[cfg(target_os = "linux")]
fn policy_with_runtime_read_only(
    policy: &SandboxPolicy,
    runtime_read_only: &[PathBuf],
) -> SandboxPolicy {
    let mut effective_policy = policy.clone();
    for path in runtime_read_only {
        if !effective_policy.filesystem.read_only.contains(path) {
            effective_policy.filesystem.read_only.push(path.clone());
        }
    }
    effective_policy
}

#[cfg(target_os = "linux")]
pub(crate) fn ca_runtime_read_only_paths(ca_paths: Option<&(PathBuf, PathBuf)>) -> Vec<PathBuf> {
    let Some((certificate, bundle)) = ca_paths else {
        return Vec::new();
    };
    let mut paths = Vec::with_capacity(3);
    if let Some(directory) = certificate.parent() {
        paths.push(directory.to_path_buf());
    }
    paths.push(certificate.clone());
    paths.push(bundle.clone());
    paths
}

/// Prefix of environment variable names reserved for `OpenShell`.
pub(crate) const RESERVED_ENV_PREFIX: &str = "OPENSHELL_";

const SUPERVISOR_ONLY_ENV_VARS: &[&str] = &[
    openshell_core::sandbox_env::OCI_IMAGE_USER,
    openshell_core::sandbox_env::SANDBOX_UID,
    openshell_core::sandbox_env::SANDBOX_GID,
    openshell_core::sandbox_env::SANDBOX_TOKEN,
    openshell_core::sandbox_env::SANDBOX_TOKEN_FILE,
    openshell_core::sandbox_env::K8S_SA_TOKEN_FILE,
    openshell_core::sandbox_env::TLS_CA,
    openshell_core::sandbox_env::TLS_CERT,
    openshell_core::sandbox_env::TLS_KEY,
    openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET,
    openshell_core::sandbox_env::NETWORK_RUNTIME_CAPABILITIES,
];

const PROXY_ENV_VARS: &[&str] = &[
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "all_proxy",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "grpc_proxy",
    "NODE_USE_ENV_PROXY",
];

pub fn is_supervisor_only_env_var(key: &str) -> bool {
    SUPERVISOR_ONLY_ENV_VARS.contains(&key)
}

fn strip_supervisor_only_env(cmd: &mut Command) {
    for key in SUPERVISOR_ONLY_ENV_VARS {
        cmd.env_remove(key);
    }
}

/// Remove ambient proxy routing from a transparently mediated child.
pub fn strip_proxy_env(cmd: &mut Command) {
    for key in PROXY_ENV_VARS {
        cmd.env_remove(key);
    }
}

/// [`strip_proxy_env`] for synchronous exec commands.
pub fn strip_proxy_env_std(cmd: &mut std::process::Command) {
    for key in PROXY_ENV_VARS {
        cmd.env_remove(key);
    }
}

/// Whether an environment key can redirect a child around transparent
/// network mediation.
#[must_use]
pub fn is_proxy_env_var(key: &str) -> bool {
    PROXY_ENV_VARS.contains(&key)
}

fn inject_provider_env(cmd: &mut Command, provider_env: &HashMap<String, String>) {
    for (key, value) in provider_env {
        if is_supervisor_only_env_var(key) {
            continue;
        }
        cmd.env(key, value);
    }
}

/// Derive the child USER and HOME from the policy's sandbox identity.
///
/// Name-based identities use their passwd entry. Numeric identities have no
/// reliable passwd entry, so their workspace remains the portable fallback.
pub(crate) fn session_user_and_home(
    policy: &SandboxPolicy,
    workdir_home: Option<&str>,
) -> (String, String) {
    let (user, default_home) = match policy.process.run_as_user.as_deref() {
        Some(user) if !user.is_empty() => {
            if user.parse::<u32>().is_ok() {
                (user.to_string(), "/sandbox".to_string())
            } else {
                let home = User::from_name(user).ok().flatten().map_or_else(
                    || format!("/home/{user}"),
                    |entry| entry.dir.to_string_lossy().into_owned(),
                );
                (user.to_string(), home)
            }
        }
        _ => ("sandbox".to_string(), "/sandbox".to_string()),
    };
    let home = workdir_home.map_or(default_home, str::to_string);
    (user, home)
}

fn apply_canonical_process_environment(
    cmd: &mut Command,
    policy: &SandboxPolicy,
    workspace: &ResolvedWorkspace,
    interactive: bool,
    user_environment: &HashMap<String, String>,
) {
    // The canonical process inherits the sandbox's environment so the image's
    // own ENV (PATH, LANG, JAVA_HOME, ...) reaches the workload. Remove the
    // reserved OPENSHELL_ namespace inherited from the sandbox itself, which
    // carries its own control state (for example the serialized user
    // environment and log level), then restore the one marker the workload is
    // meant to see. The gateway rejects declared variables in this namespace.
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|key| key.starts_with(RESERVED_ENV_PREFIX))
        {
            cmd.env_remove(key);
        }
    }
    cmd.env(openshell_core::sandbox_env::SANDBOX, "1");
    cmd.envs(user_environment);
    let (session_user, session_home) = session_user_and_home(policy, workspace.home());
    // Resolve a shell present in the workload image. This code runs inside the
    // workload boundary, where the image filesystem is visible.
    let shell = openshell_core::shell::detect_login_shell();

    for (key, value) in [
        ("HOME", session_home.as_str()),
        ("USER", session_user.as_str()),
        ("SHELL", shell.as_str()),
        (
            "TERM",
            if interactive {
                "xterm-256color"
            } else {
                "dumb"
            },
        ),
    ] {
        if !user_environment.contains_key(key) {
            cmd.env(key, value);
        }
    }
}

static BOUNDARY_USER_ENVIRONMENT: OnceLock<HashMap<String, String>> = OnceLock::new();

#[cfg(target_os = "linux")]
pub(crate) fn install_boundary_user_environment(
    environment: HashMap<String, String>,
) -> Result<(), String> {
    BOUNDARY_USER_ENVIRONMENT
        .set(environment)
        .map_err(|_| "boundary workload environment already installed".to_string())
}

pub(crate) fn configured_user_environment() -> HashMap<String, String> {
    if let Some(environment) = BOUNDARY_USER_ENVIRONMENT.get() {
        return environment.clone();
    }
    std::env::var(openshell_core::sandbox_env::USER_ENVIRONMENT)
        .ok()
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

/// Composes the environment of a canonical workload process. Shared by the
/// PTY and pipe spawn paths so both apply the same layering: the inherited
/// sandbox environment minus the reserved `OPENSHELL_` namespace, the
/// declared user environment, supervisor-only and proxy variables stripped,
/// provider placeholders, TLS trust paths, and finally the OTLP relay
/// default, applied last so a provider cannot redirect traces, and only
/// while the relay is active and neither the declared environment nor the
/// image names an OTLP endpoint of its own.
#[allow(clippy::too_many_arguments)]
fn compose_canonical_process_environment(
    cmd: &mut Command,
    policy: &SandboxPolicy,
    workspace: &ResolvedWorkspace,
    interactive: bool,
    user_environment: &HashMap<String, String>,
    provider_env: &HashMap<String, String>,
    ca_paths: Option<&(PathBuf, PathBuf)>,
    tls_environment_mode: child_env::TlsEnvironmentMode,
    otlp_relay_active: bool,
) {
    apply_canonical_process_environment(cmd, policy, workspace, interactive, user_environment);
    strip_supervisor_only_env(cmd);
    inject_provider_env(cmd, provider_env);
    strip_proxy_env(cmd);
    // In interception mode OpenShell trust is authoritative. In direct
    // additional-CA mode, retain all caller values and only fill gaps.
    if let Some((ca_cert_path, combined_bundle_path)) = ca_paths {
        // Provider credentials are injected before this point. Reassert
        // caller TLS values in additive mode so a provider environment
        // cannot accidentally replace a caller-selected trust store.
        if matches!(
            tls_environment_mode,
            child_env::TlsEnvironmentMode::FillMissing
        ) {
            for (key, value) in user_environment {
                if child_env::is_tls_environment_variable(key) {
                    cmd.env(key, value);
                }
            }
        }
        for (key, value) in child_env::tls_env_vars_for_mode(
            ca_cert_path,
            combined_bundle_path,
            tls_environment_mode,
            user_environment,
        ) {
            cmd.env(key, value);
        }
    }
    child_env::apply_otlp_relay_env(
        cmd,
        otlp_relay_active,
        child_env::ChildEnvironment::Inherited,
        user_environment,
        &[],
    );
}

#[cfg(unix)]
pub fn harden_child_process() -> std::io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    // Called between fork and exec: errors must stay errno-based and
    // allocation-free so std's pre_exec error pipe carries the real errno
    // to the parent instead of the EINVAL fallback for non-os errors.
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(std::io::Error::from)?;

    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(std::io::Error::from)?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
const CGROUP_PIDS_MAX_PATH: &str = "/sys/fs/cgroup/pids.max";

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimePidLimitStatus {
    Limited(u64),
    Unlimited,
    Unavailable(String),
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimePidLimitMode {
    Warn,
    Require,
}

#[cfg(target_os = "linux")]
pub fn check_runtime_pid_limit(mode: RuntimePidLimitMode) -> Result<()> {
    check_runtime_pid_limit_status(runtime_pid_limit_status(), mode)
}

#[cfg(target_os = "linux")]
fn check_runtime_pid_limit_status(
    status: RuntimePidLimitStatus,
    mode: RuntimePidLimitMode,
) -> Result<()> {
    match status {
        RuntimePidLimitStatus::Limited(limit) => {
            debug!(pids_max = limit, "runtime PID limit detected");
            Ok(())
        }
        RuntimePidLimitStatus::Unlimited => {
            let message = "runtime cgroup pids.max is unlimited; configure the compute driver or container runtime to enforce a PID limit";
            if matches!(mode, RuntimePidLimitMode::Require) {
                Err(miette::miette!(message))
            } else {
                tracing::warn!("{message}");
                Ok(())
            }
        }
        RuntimePidLimitStatus::Unavailable(reason) => {
            let message = format!(
                "runtime cgroup pids.max is unavailable ({reason}); configure the compute driver or container runtime to enforce a PID limit"
            );
            if matches!(mode, RuntimePidLimitMode::Require) {
                Err(miette::miette!(message))
            } else {
                tracing::warn!("{message}");
                Ok(())
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn runtime_pid_limit_status() -> RuntimePidLimitStatus {
    match std::fs::read_to_string(CGROUP_PIDS_MAX_PATH) {
        Ok(contents) => parse_pids_max(&contents),
        Err(err) => RuntimePidLimitStatus::Unavailable(err.to_string()),
    }
}

#[cfg(target_os = "linux")]
fn parse_pids_max(contents: &str) -> RuntimePidLimitStatus {
    let raw = contents.trim();
    if raw.eq_ignore_ascii_case("max") {
        return RuntimePidLimitStatus::Unlimited;
    }
    match raw.parse::<u64>() {
        Ok(limit) => RuntimePidLimitStatus::Limited(limit),
        Err(err) => {
            RuntimePidLimitStatus::Unavailable(format!("invalid pids.max value {raw:?}: {err}"))
        }
    }
}

#[cfg(target_os = "linux")]
pub fn spawn_command_with_workload_launcher(
    launcher: &crate::linux::workload_launcher::WorkloadLauncher,
    mut cmd: Command,
) -> std::io::Result<Child> {
    let runtime = tokio::runtime::Handle::current();
    launcher.execute(move || {
        let _guard = runtime.enter();
        cmd.spawn()
    })?
}

#[cfg(target_os = "linux")]
pub fn spawn_std_command_with_workload_launcher(
    launcher: &crate::linux::workload_launcher::WorkloadLauncher,
    mut cmd: std::process::Command,
) -> std::io::Result<std::process::Child> {
    launcher.execute(move || cmd.spawn())?
}

/// Handle to a running process.
pub struct ProcessHandle {
    child: Child,
    pid: u32,
    io: Option<ProcessIo>,
    terminal: Arc<AtomicBool>,
    signal_lock: Arc<std::sync::Mutex<()>>,
    #[cfg(target_os = "linux")]
    managed_child: Option<managed_children::ManagedChild>,
}

/// Supervisor-owned canonical-process I/O. These handles outlive individual
/// SSH attachments and are consumed by the main-session multiplexer.
pub enum ProcessIo {
    Pty(std::fs::File),
    Pipes {
        stdin: ChildStdin,
        stdout: ChildStdout,
        stderr: ChildStderr,
    },
}

impl ProcessHandle {
    /// Spawn a new process.
    ///
    /// # Errors
    ///
    /// Returns an error if the process fails to start.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        launcher: &crate::linux::workload_launcher::WorkloadLauncher,
        program: &str,
        args: &[String],
        workspace: &ResolvedWorkspace,
        interactive: bool,
        policy: &SandboxPolicy,
        ca_paths: Option<&(PathBuf, PathBuf)>,
        tls_environment_mode: child_env::TlsEnvironmentMode,
        provider_env: &HashMap<String, String>,
        otlp_relay_active: bool,
    ) -> Result<Self> {
        Self::spawn_impl(
            launcher,
            program,
            args,
            workspace,
            interactive,
            policy,
            ca_paths,
            tls_environment_mode,
            provider_env,
            otlp_relay_active,
        )
    }

    /// Spawn a new process (non-Linux platforms).
    ///
    /// # Errors
    ///
    /// Returns an error if the process fails to start.
    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        program: &str,
        args: &[String],
        workspace: &ResolvedWorkspace,
        interactive: bool,
        policy: &SandboxPolicy,
        ca_paths: Option<&(PathBuf, PathBuf)>,
        tls_environment_mode: child_env::TlsEnvironmentMode,
        provider_env: &HashMap<String, String>,
        otlp_relay_active: bool,
    ) -> Result<Self> {
        Self::spawn_impl(
            program,
            args,
            workspace,
            interactive,
            policy,
            ca_paths,
            tls_environment_mode,
            provider_env,
            otlp_relay_active,
        )
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    fn spawn_impl(
        launcher: &crate::linux::workload_launcher::WorkloadLauncher,
        program: &str,
        args: &[String],
        workspace: &ResolvedWorkspace,
        interactive: bool,
        policy: &SandboxPolicy,
        ca_paths: Option<&(PathBuf, PathBuf)>,
        tls_environment_mode: child_env::TlsEnvironmentMode,
        provider_env: &HashMap<String, String>,
        otlp_relay_active: bool,
    ) -> Result<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args).kill_on_drop(true);

        let mut pty_master = None;
        let mut terminal_slave_fd = None;
        if interactive {
            let winsize = nix::pty::Winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let pty = nix::pty::openpty(Some(&winsize), None).into_diagnostic()?;
            let master = std::fs::File::from(pty.master);
            let slave = std::fs::File::from(pty.slave);
            terminal_slave_fd = Some(slave.as_raw_fd());
            cmd.stdin(slave.try_clone().into_diagnostic()?)
                .stdout(slave.try_clone().into_diagnostic()?)
                .stderr(slave);
            pty_master = Some(master);
        } else {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }

        // Build the entrypoint's environment. It also strips supervisor-only
        // identity material: the entrypoint drops to the sandbox user before
        // `exec`, and without the strip sandbox code could recover
        // supervisor credentials from its inherited environment.
        compose_canonical_process_environment(
            &mut cmd,
            policy,
            workspace,
            interactive,
            &configured_user_environment(),
            provider_env,
            ca_paths,
            tls_environment_mode,
            otlp_relay_active,
        );

        if let Some(dir) = workspace.root() {
            cmd.current_dir(dir);
        }

        // Probe Landlock availability and emit OCSF logs from the parent
        // process where the tracing subscriber is functional. The child's
        // pre_exec context cannot reliably emit structured logs.
        #[cfg(target_os = "linux")]
        sandbox::linux::log_sandbox_readiness(policy, workspace.root());

        // Prepare the Landlock ruleset as the workload UID. Inaccessible paths
        // are already unavailable to the child and remain omitted.
        #[cfg(target_os = "linux")]
        let runtime_read_only = ca_runtime_read_only_paths(ca_paths);
        let prepared_sandbox = prepare_child_sandbox(policy, workspace.root(), &runtime_read_only)
            .map_err(|err| miette::miette!("Failed to prepare sandbox: {err}"))?;
        #[cfg(target_os = "linux")]
        let child_hardening = crate::linux::child_seccomp::prepare(std::process::id())
            .map_err(|error| miette::miette!("prepare child self-protection filter: {error}"))?;
        // Landlock best-effort degradation is reported to this thread over a
        // CLOEXEC pipe instead of being logged from the forked child.
        let landlock_report = sandbox::linux::LandlockReportPipe::new()
            .map_err(|error| miette::miette!("create Landlock report pipe: {error}"))?;
        let landlock_report_fd = landlock_report.child_fd();
        #[cfg(target_os = "linux")]
        let child_install = sandbox::linux::ChildSandboxInstall::new(
            prepared_sandbox,
            child_hardening,
            landlock_report_fd,
        );
        // Set up process group for signal handling (non-interactive mode only).
        // In interactive mode, we inherit the parent's process group to maintain
        // proper terminal control for shells and interactive programs.
        // SAFETY: pre_exec runs after fork but before exec in the child of a
        // multithreaded process. The hook uses raw session/process-group and
        // TTY syscalls plus harden_child_process (rlimit/prctl), then installs
        // only parent-prebuilt sandbox state; a best-effort Landlock failure
        // crosses to the parent as one fixed-size pipe record. The success and
        // degradation paths allocate nothing and emit no tracing or OCSF; a
        // hard error returns an errno-based io::Error, which std reports
        // across the fork pipe without allocating (it forwards the raw errno
        // and falls back to EINVAL for non-os errors).
        {
            // Rebind as mut so the FnMut closure can run the install, which
            // takes the prepared sandbox out of its Option.
            // pre_exec is only called once (after fork, before exec).
            #[cfg(target_os = "linux")]
            let mut child_install = child_install;
            #[allow(unsafe_code)]
            // SAFETY: pre_exec only registers the hook; the closure runs
            // post-fork and pre-exec in the child process, never in the
            // launcher parent.
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(slave_fd) = terminal_slave_fd {
                        if libc::setsid() < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        set_controlling_tty(slave_fd)?;
                    } else if libc::setpgid(0, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }

                    harden_child_process()?;

                    // Phase 2 (as unprivileged user): Enforce the prepared
                    // Landlock ruleset via restrict_self() and install the
                    // prebuilt seccomp filters.
                    // restrict_self() does not require root.
// Enter network namespace before applying other restrictions.
                    if let Some(fd) = netns_fd {
                        let result = libc::setns(fd, libc::CLONE_NEWNET);
                        if result != 0 {
                            return Err(std::io::Error::other(format!(
                                "failed to enter network namespace: {}",
                                std::io::Error::last_os_error()
                            )));
                        }
                    }

                    // Drop privileges unless the guest opted into a root
                    // entrypoint (OPENSHELL_DEFER_PRIVILEGE_DROP=1). initgroups/
                    // setgid/setuid need /etc/group and /etc/passwd which would
                    // be blocked if Landlock were already enforced.
                    if enforcement_mode.uses_privileged_process_setup()
                        && should_drop_privileges_before_exec()
                    {
                        drop_privileges_with_identity(&policy, resolved_identity)
                            .map_err(|err| std::io::Error::other(err.to_string()))?;
                    }
                    harden_child_process().map_err(|err| std::io::Error::other(err.to_string()))?;

                    // Phase 2: Enforce the prepared Landlock ruleset via
                    // restrict_self() + apply seccomp. restrict_self() does
                    // not require root (and also works when the entrypoint
                    // remains root under DEFER_PRIVILEGE_DROP).
                    #[cfg(target_os = "linux")]
                    child_install.enforce()?;

                    Ok(())
                });
            }
        }

        // The registry lock is held across spawn and the Landlock report
        // drain so a child exiting during the drain is registered before
        // the orphan reaper can consider it.
        #[cfg(target_os = "linux")]
        let mut child_registry = managed_children::lock();
        // Name the program in the error: a bare "No such file or directory"
        // here is otherwise indistinguishable from a missing working directory
        // or interpreter, and is a common failure on images that lack the
        // requested shell/binary (e.g. bash on Alpine).
        if enforcement_mode.uses_privileged_process_setup()
            && !should_drop_privileges_before_exec()
        {
            info!(
                program,
                "Deferring privilege drop: entrypoint starts as root and must drop itself"
            );
        }
        #[cfg(target_os = "linux")]
        let mut child = landlock_report
            .spawn_and_drain(|| spawn_command_with_workload_launcher(launcher, cmd))
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to spawn sandbox entrypoint process '{program}'"))?;
        #[cfg(not(target_os = "linux"))]
        let mut child = cmd
            .spawn()
            .into_diagnostic()
            .wrap_err_with(|| format!("failed to spawn sandbox entrypoint process '{program}'"))?;
        let pid = child.id().unwrap_or(0);
        let managed_child = child_registry.register(pid);
        drop(child_registry);

        let io = if let Some(master) = pty_master {
            ProcessIo::Pty(master)
        } else {
            ProcessIo::Pipes {
                stdin: child.stdin.take().expect("canonical stdin must be piped"),
                stdout: child.stdout.take().expect("canonical stdout must be piped"),
                stderr: child.stderr.take().expect("canonical stderr must be piped"),
            }
        };

        debug!(pid, program, "Process spawned");

        Ok(Self {
            child,
            pid,
            io: Some(io),
            terminal: Arc::new(AtomicBool::new(false)),
            signal_lock: Arc::new(std::sync::Mutex::new(())),
            #[cfg(target_os = "linux")]
            managed_child,
        })
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::too_many_arguments)]
    fn spawn_impl(
        program: &str,
        args: &[String],
        workspace: &ResolvedWorkspace,
        interactive: bool,
        policy: &SandboxPolicy,
        ca_paths: Option<&(PathBuf, PathBuf)>,
        tls_environment_mode: child_env::TlsEnvironmentMode,
        provider_env: &HashMap<String, String>,
        otlp_relay_active: bool,
    ) -> Result<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args).kill_on_drop(true);

        let mut pty_master = None;
        let mut terminal_slave_fd = None;
        #[cfg(unix)]
        if interactive {
            let winsize = nix::pty::Winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let pty = nix::pty::openpty(Some(&winsize), None).into_diagnostic()?;
            let master = std::fs::File::from(pty.master);
            let slave = std::fs::File::from(pty.slave);
            terminal_slave_fd = Some(slave.as_raw_fd());
            cmd.stdin(slave.try_clone().into_diagnostic()?)
                .stdout(slave.try_clone().into_diagnostic()?)
                .stderr(slave);
            pty_master = Some(master);
        }
        if !interactive {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }

        // Build the entrypoint's environment, without supervisor-only
        // identity material.
        compose_canonical_process_environment(
            &mut cmd,
            policy,
            workspace,
            interactive,
            &configured_user_environment(),
            provider_env,
            ca_paths,
            tls_environment_mode,
            otlp_relay_active,
        );

        if let Some(dir) = workspace.root() {
            cmd.current_dir(dir);
        }

        // Create a dedicated session for PTY children and a dedicated process
        // group for pipe children so attachment signals target only the
        // canonical workload tree.
        // SAFETY: pre_exec runs after fork but before exec in the child process.
        // setpgid is async-signal-safe and safe to call in this context.
        #[cfg(unix)]
        {
            let policy = policy.clone();
            let workdir = workspace.owned_root();
            #[allow(unsafe_code)]
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(slave_fd) = terminal_slave_fd {
                        if libc::setsid() < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        set_controlling_tty(slave_fd)?;
                    } else if libc::setpgid(0, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }

                    harden_child_process()?;
// Drop privileges before applying sandbox restrictions
                    // unless OPENSHELL_DEFER_PRIVILEGE_DROP=1.
                    if enforcement_mode.uses_privileged_process_setup()
                        && should_drop_privileges_before_exec()
                    {
                        drop_privileges_with_identity(&policy, resolved_identity)
                            .map_err(|err| std::io::Error::other(err.to_string()))?;
                    }
                    harden_child_process().map_err(|err| std::io::Error::other(err.to_string()))?;
                    sandbox::apply(&policy, workdir.as_deref())
                        .map_err(|err| std::io::Error::other(err.to_string()))?;

                    Ok(())
                });
            }
        }

        if enforcement_mode.uses_privileged_process_setup()
            && !should_drop_privileges_before_exec()
        {
            info!(
                program,
                "Deferring privilege drop: entrypoint starts as root and must drop itself"
            );
        }

        let mut child = cmd.spawn().into_diagnostic()?;
        let pid = child.id().unwrap_or(0);
        #[cfg(target_os = "linux")]
        managed_children::register(pid);

        debug!(pid, program, "Process spawned");

        let io = if let Some(master) = pty_master {
            ProcessIo::Pty(master)
        } else {
            ProcessIo::Pipes {
                stdin: child.stdin.take().expect("canonical stdin must be piped"),
                stdout: child.stdout.take().expect("canonical stdout must be piped"),
                stderr: child.stderr.take().expect("canonical stderr must be piped"),
            }
        };

        Ok(Self {
            child,
            pid,
            io: Some(io),
            terminal: Arc::new(AtomicBool::new(false)),
            signal_lock: Arc::new(std::sync::Mutex::new(())),
        })
    }

    /// Get the process ID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Transfer retained stdio to the main-session multiplexer.
    pub fn take_io(&mut self) -> ProcessIo {
        self.io.take().expect("canonical process I/O already taken")
    }

    /// Shared state used by an independent boundary signal handle.
    #[must_use]
    pub fn signaling_state(&self) -> (Arc<AtomicBool>, Arc<std::sync::Mutex<()>>) {
        (self.terminal.clone(), self.signal_lock.clone())
    }

    /// Wait for the process to exit.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting fails.
    pub async fn wait(&mut self) -> std::io::Result<ProcessStatus> {
        let status = self.child.wait().await;
        let _signal_guard = self
            .signal_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.terminal.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Some(child) = self.managed_child.take() {
            managed_children::unregister(child);
        }
        let status = status?;
        Ok(ProcessStatus::from(status))
    }

    /// Observe an already-terminated child without blocking.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ProcessStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            let _signal_guard = self
                .signal_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.terminal.store(true, Ordering::Release);
            #[cfg(target_os = "linux")]
            if let Some(child) = self.managed_child.take() {
                managed_children::unregister(child);
            }
        }
        Ok(status.map(ProcessStatus::from))
    }

    /// Send a signal to the process.
    ///
    /// # Errors
    ///
    /// Returns an error if the signal cannot be sent.
    pub fn signal(&self, sig: Signal) -> Result<()> {
        let _signal_guard = self
            .signal_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.terminal.load(Ordering::Acquire) {
            return Err(miette::miette!("process has exited"));
        }
        let pid = i32::try_from(self.pid).unwrap_or(i32::MAX);
        signal::kill(Pid::from_raw(pid), sig).into_diagnostic()
    }

    /// Kill the process.
    ///
    /// # Errors
    ///
    /// Returns an error if the process cannot be killed.
    pub fn kill(&mut self) -> Result<()> {
        // First try SIGTERM
        if let Err(e) = self.signal(Signal::SIGTERM) {
            openshell_ocsf::ocsf_emit!(
                openshell_ocsf::ProcessActivityBuilder::new(openshell_ocsf::ctx::ctx())
                    .activity(openshell_ocsf::ActivityId::Close)
                    .severity(openshell_ocsf::SeverityId::Medium)
                    .status(openshell_ocsf::StatusId::Failure)
                    .actor_process(ocsf_launcher_process())
                    .message(format!("Failed to send SIGTERM: {e}"))
                    .build()
            );
        }

        // Give the process a moment to terminate gracefully
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Force kill if still running
        if let Some(id) = self.child.id() {
            debug!(pid = id, "Sending SIGKILL");
            let pid = i32::try_from(id).unwrap_or(i32::MAX);
            let _ = signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
        }

        Ok(())
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(child) = self.managed_child.take() {
            managed_children::unregister(child);
        }
    }
}

#[cfg(target_os = "linux")]
pub fn validate_oci_workspace_as_effective_identity(root: &Path) -> Result<()> {
    use rustix::fs::{Access, AtFlags, FileType, Mode, OFlags};

    let components = validated_workspace_components(root)?;
    let open_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut current_path = PathBuf::from("/");
    let mut current_fd = rustix::fs::open("/", open_flags, Mode::empty()).into_diagnostic()?;
    rustix::fs::accessat(
        &current_fd,
        ".",
        Access::EXEC_OK,
        AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|error| {
        miette::miette!(
            "workspace path component '{}' is not traversable by the sandbox identity in the image: {error}",
            current_path.display()
        )
    })?;

    let last_component = components.len().saturating_sub(1);
    for (index, component) in components.into_iter().enumerate() {
        current_path.push(&component);
        let stat = rustix::fs::statat(&current_fd, &component, AtFlags::SYMLINK_NOFOLLOW).map_err(
            |error| {
                if error == rustix::io::Errno::NOENT {
                    miette::miette!(
                        "image workspace path component '{}' does not exist",
                        current_path.display()
                    )
                } else {
                    miette::miette!(
                        "failed to inspect image workspace path component '{}': {error}",
                        current_path.display()
                    )
                }
            },
        )?;
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if file_type.is_symlink() {
            return Err(miette::miette!(
                "workspace path component '{}' is a symlink — refusing to follow it",
                current_path.display()
            ));
        }
        if !file_type.is_dir() {
            return Err(miette::miette!(
                "workspace path component '{}' is not a directory",
                current_path.display()
            ));
        }

        let is_workspace = index == last_component;
        rustix::fs::accessat(
            &current_fd,
            &component,
            Access::EXEC_OK,
            AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| {
            miette::miette!(
                "workspace path component '{}' is not traversable by the sandbox identity in the image: {error}",
                current_path.display()
            )
        })?;

        let next_fd = rustix::fs::openat(&current_fd, &component, open_flags, Mode::empty())
            .map_err(|error| {
                miette::miette!(
                    "failed to open image workspace path component '{}': {error}",
                    current_path.display()
                )
            })?;
        if is_workspace {
            validate_effective_workspace_write(&next_fd, &current_path)?;
        }
        current_fd = next_fd;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_effective_workspace_write(fd: &impl std::os::fd::AsFd, path: &Path) -> Result<()> {
    use rustix::fs::{AtFlags, Mode, OFlags};

    let mode = Mode::RUSR | Mode::WUSR;
    let tmpfile_flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    match rustix::fs::openat(fd, ".", tmpfile_flags, mode) {
        Ok(_probe) => return Ok(()),
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::ISDIR | rustix::io::Errno::NOTSUP) => {}
        Err(error) => {
            return Err(miette::miette!(
                "workspace path component '{}' is not writable by the sandbox identity in the image: {error}",
                path.display()
            ));
        }
    }

    // Some filesystems do not implement O_TMPFILE. Fall back to a short-lived,
    // no-follow entry. A collision fails closed after bounded retries.
    let create_flags =
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for attempt in 0..16 {
        let name = format!(".openshell-workdir-probe-{}-{attempt}", std::process::id());
        match rustix::fs::openat(fd, &name, create_flags, mode) {
            Ok(_probe) => {
                rustix::fs::unlinkat(fd, &name, AtFlags::empty()).map_err(|error| {
                    miette::miette!(
                        "workspace write probe cleanup failed for '{}': {error}",
                        path.display()
                    )
                })?;
                return Ok(());
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => {
                return Err(miette::miette!(
                    "workspace path component '{}' is not writable by the sandbox identity in the image: {error}",
                    path.display()
                ));
            }
        }
    }

    Err(miette::miette!(
        "workspace write probe could not allocate a unique entry in '{}'",
        path.display()
    ))
}

#[cfg(target_os = "linux")]
fn validated_workspace_components(root: &Path) -> Result<Vec<std::ffi::OsString>> {
    let root_str = root
        .to_str()
        .ok_or_else(|| miette::miette!("workspace path must be valid UTF-8"))?;
    let validated_root = openshell_core::driver_mounts::resolve_oci_workspace_root(root_str)
        .map_err(|error| miette::miette!(error))?;
    if Path::new(&validated_root) != root
        || validated_root == openshell_core::driver_mounts::DEFAULT_WORKSPACE_ROOT
    {
        return Err(miette::miette!(
            "workspace path '{}' must be a normalized absolute non-fallback path",
            root.display()
        ));
    }

    root.components()
        .skip(1)
        .map(|component| match component {
            std::path::Component::Normal(component) => Ok(component.to_os_string()),
            _ => Err(miette::miette!(
                "workspace path '{}' must be normalized",
                root.display()
            )),
        })
        .collect()
}

#[cfg(unix)]
fn identity_can_traverse(
    metadata: &std::fs::Metadata,
    uid: Option<Uid>,
    gid: Option<Gid>,
    supplementary_gids: &[Gid],
) -> bool {
    identity_has_permissions(metadata, uid, gid, supplementary_gids, 0o1)
}

#[cfg(unix)]
fn identity_has_permissions(
    metadata: &std::fs::Metadata,
    uid: Option<Uid>,
    gid: Option<Gid>,
    supplementary_gids: &[Gid],
    required: u32,
) -> bool {
    let user_id = uid.unwrap_or_else(nix::unistd::geteuid).as_raw();
    if user_id == 0 {
        return true;
    }

    let group_id = gid.unwrap_or_else(nix::unistd::getegid).as_raw();
    let mode = metadata.permissions().mode();
    if metadata.uid() == user_id {
        mode & (required << 6) == required << 6
    } else if metadata.gid() == group_id
        || supplementary_gids
            .iter()
            .any(|supplementary_gid| supplementary_gid.as_raw() == metadata.gid())
    {
        mode & (required << 3) == required << 3
    } else {
        mode & required == required
    }
}

#[cfg(not(any(
    target_os = "aix",
    target_os = "haiku",
    target_os = "illumos",
    target_os = "ios",
    target_os = "macos",
    target_os = "redox",
    target_os = "solaris"
)))]
fn named_user_supplementary_groups(user_name: &str, primary_gid: Gid) -> Result<Vec<Gid>> {
    let user_name = CString::new(user_name).map_err(|_| miette::miette!("Invalid user name"))?;
    nix::unistd::getgrouplist(user_name.as_c_str(), primary_gid).into_diagnostic()
}

#[cfg(any(
    target_os = "aix",
    target_os = "haiku",
    target_os = "illumos",
    target_os = "ios",
    target_os = "macos",
    target_os = "redox",
    target_os = "solaris"
))]
#[allow(clippy::unnecessary_wraps)]
fn named_user_supplementary_groups(_user_name: &str, _primary_gid: Gid) -> Result<Vec<Gid>> {
    // Privilege dropping does not call initgroups on these targets.
    Ok(Vec::new())
}

#[cfg(unix)]
fn chown_children(
    dir: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
    do_chown: &impl Fn(&Path, Option<Uid>, Option<Gid>) -> nix::Result<()>,
) -> Result<()> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.into_diagnostic()?;
                chown_recursive(&entry.path(), uid, gid, do_chown)?;
            }
        }
        Err(error) => {
            debug!(
                path = %dir.display(),
                %error,
                "Cannot list directory during sandbox home chown"
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn chown_recursive(
    path: &Path,
    uid: Option<Uid>,
    gid: Option<Gid>,
    do_chown: &impl Fn(&Path, Option<Uid>, Option<Gid>) -> nix::Result<()>,
) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).into_diagnostic()?;
    if meta.file_type().is_symlink() {
        debug!(path = %path.display(), "Skipping symlink during sandbox home chown");
        return Ok(());
    }

    if let Err(error) = do_chown(path, uid, gid) {
        if error == nix::errno::Errno::EROFS {
            debug!(path = %path.display(), "Skipping read-only path during sandbox home chown");
            return Ok(());
        }
        return Err(error).into_diagnostic();
    }

    if meta.is_dir() {
        chown_children(path, uid, gid, do_chown)?;
    }

    Ok(())
}

/// Prepare filesystem for the sandboxed process.
///
/// Creates `read_write` directories if they don't exist and sets ownership
/// on newly-created paths to the configured sandbox user/group. This runs as
/// the supervisor (root) before forking the child process.
///
/// Accepts both name-based identities (resolved via `/etc/passwd`) and numeric
/// UIDs/GIDs (passed directly to `chown` without a passwd lookup).
#[cfg(unix)]
pub fn prepare_filesystem(policy: &SandboxPolicy) -> Result<()> {
    prepare_filesystem_with_identity(policy, ResolvedProcessIdentity::default(), None, false)
}

#[cfg(unix)]
pub fn prepare_filesystem_with_identity(
    policy: &SandboxPolicy,
    resolved_identity: ResolvedProcessIdentity,
    workdir: Option<&str>,
    prepare_workspace: bool,
) -> Result<()> {
    use nix::unistd::chown;

    // If no user/group configured, nothing to do
    if policy
        .process
        .run_as_user
        .as_deref()
        .is_none_or(str::is_empty)
        && policy
            .process
            .run_as_group
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Ok(());
    }

    let (uid, gid, supplementary_gids) = resolve_filesystem_identity(policy, resolved_identity)?;

    // Docker owns workspace resolution and must make the selected root usable
    // by the final effective identity, including when both policy identity
    // fields were explicit. Validate it before processing any user-authored
    // read-write paths so an unsafe image path fails first. Other drivers
    // retain their preparation.
    if prepare_workspace {
        let workspace = workdir.ok_or_else(|| {
            miette::miette!("local container driver did not supply a workspace workdir")
        })?;
        let workspace = Path::new(workspace);
        if workspace == Path::new(openshell_core::driver_mounts::DEFAULT_WORKSPACE_ROOT) {
            info!(path = %workspace.display(), ?uid, ?gid, "Preparing managed workspace");
            prepare_oci_workspace(workspace, uid, gid, &supplementary_gids)?;
        } else {
            info!(path = %workspace.display(), ?uid, ?gid, "Validating image workspace authority");
            #[cfg(target_os = "linux")]
            validate_oci_workspace_in_subprocess(policy, resolved_identity, workspace)?;
            #[cfg(not(target_os = "linux"))]
            validate_oci_workspace(workspace, uid, gid, &supplementary_gids)?;
        }
    }

    // Create missing read_write paths and only chown the ones we created.
    for path in &policy.filesystem.read_write {
        if prepare_read_write_path(path)? {
            debug!(
                path = %path.display(),
                ?uid,
                ?gid,
                "Setting ownership on newly created read_write path"
            );
            chown(path, uid, gid).into_diagnostic()?;
        }
    }

    // Retain the existing Kubernetes/OpenShift behavior for driver-injected
    // numeric identities. Docker clears this variable and does not receive
    // identity-specific workspace preparation. Under DEFER_PRIVILEGE_DROP the
    // entrypoint stays root after this chown so it can seal trust anchors.
    if std::env::var(openshell_core::sandbox_env::SANDBOX_UID).is_ok_and(|uid| !uid.is_empty()) {
        let sandbox_home = Path::new("/sandbox");
        if sandbox_home.exists() {
            info!(?uid, ?gid, "Chowning /sandbox for driver-injected UID/GID");
            chown_sandbox_home(sandbox_home, uid, gid)?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn resolve_filesystem_identity(
    policy: &SandboxPolicy,
    resolved_identity: ResolvedProcessIdentity,
) -> Result<(Option<Uid>, Option<Gid>, Vec<Gid>)> {
    let user_name = policy
        .process
        .run_as_user
        .as_deref()
        .filter(|name| !name.is_empty());
    let group_name = policy
        .process
        .run_as_group
        .as_deref()
        .filter(|name| !name.is_empty());

    let uid = match resolved_identity.uid() {
        Some(uid) => Some(Uid::from_raw(uid)),
        None => match user_name {
            Some(name) if name.parse::<u32>().is_ok() => {
                Some(Uid::from_raw(name.parse().into_diagnostic()?))
            }
            Some(name) => User::from_name(name).into_diagnostic()?.map(|u| u.uid),
            _ => None,
        },
    };

    // Resolve GID: numeric values are passed directly; names resolve via group.
    let gid = match resolved_identity.gid() {
        Some(gid) => Some(Gid::from_raw(gid)),
        None => match group_name {
            Some(name) if name.parse::<u32>().is_ok() => {
                Some(Gid::from_raw(name.parse().into_diagnostic()?))
            }
            Some(name) => Group::from_name(name).into_diagnostic()?.map(|g| g.gid),
            _ => None,
        },
    };

    let supplementary_gids = match user_name {
        Some(name) if name.parse::<u32>().is_err() => {
            let primary_gid = if let Some(gid) = gid {
                gid
            } else {
                let uid =
                    uid.ok_or_else(|| miette::miette!("Failed to resolve sandbox user '{name}'"))?;
                User::from_uid(uid)
                    .into_diagnostic()?
                    .ok_or_else(|| miette::miette!("Failed to resolve user from UID {uid}"))?
                    .gid
            };
            if resolved_identity.uid().is_some() {
                crate::identity::resolve_oci_supplementary_gids(name, primary_gid.as_raw())?
                    .into_iter()
                    .map(Gid::from_raw)
                    .collect()
            } else {
                named_user_supplementary_groups(name, primary_gid)?
            }
        }
        _ => Vec::new(),
    };

    Ok((uid, gid, supplementary_gids))
}

#[cfg(not(unix))]
pub fn prepare_filesystem(_policy: &SandboxPolicy) -> Result<()> {
    Ok(())
}

// `effective_gid`/`effective_uid` are intentionally parallel names (same role
// for different identifiers) and the noise from renaming would obscure intent.
#[cfg(unix)]
#[allow(clippy::similar_names)]
pub fn drop_privileges(policy: &SandboxPolicy) -> Result<()> {
    drop_privileges_with_identity(policy, ResolvedProcessIdentity::default())
}

#[cfg(unix)]
#[allow(clippy::similar_names)]
pub fn drop_privileges_with_identity(
    policy: &SandboxPolicy,
    resolved_identity: ResolvedProcessIdentity,
) -> Result<()> {
    let user_name = match policy.process.run_as_user.as_deref() {
        Some(name) if !name.is_empty() => Some(name),
        _ => None,
    };
    let group_name = match policy.process.run_as_group.as_deref() {
        Some(name) if !name.is_empty() => Some(name),
        _ => None,
    };

    // If no user/group is configured and we are running as root, fall back to
    // "sandbox:sandbox" instead of silently keeping root.  This covers the
    // local/dev-mode path for drivers that provide no identity metadata.
    // For non-root runtimes, the no-op is safe -- we are already unprivileged.
    if user_name.is_none() && group_name.is_none() {
        if nix::unistd::geteuid().is_root() {
            let mut fallback = policy.clone();
            fallback.process.run_as_user = Some("sandbox".into());
            fallback.process.run_as_group = Some("sandbox".into());
            return drop_privileges_with_identity(&fallback, resolved_identity);
        }
        return Ok(());
    }

    // Resolve UID: numeric values are used directly; names resolve via passwd.
    let target_uid = match resolved_identity.uid() {
        Some(uid) => Uid::from_raw(uid),
        None => match user_name {
            Some(name) if name.parse::<u32>().is_ok() => {
                Uid::from_raw(name.parse().into_diagnostic()?)
            }
            Some(name) => {
                User::from_name(name)
                    .into_diagnostic()?
                    .ok_or_else(|| miette::miette!("Sandbox user not found: {name}"))?
                    .uid
            }
            None => nix::unistd::geteuid(),
        },
    };

    // Resolve group: if a numeric GID is configured use it directly.
    // Otherwise try name resolution, then fall back to current user's primary group.
    let target_gid = match resolved_identity.gid() {
        Some(gid) => Gid::from_raw(gid),
        None => match group_name {
            Some(name) if name.parse::<u32>().is_ok() => {
                Gid::from_raw(name.parse().into_diagnostic()?)
            }
            Some(name) => {
                Group::from_name(name)
                    .into_diagnostic()?
                    .ok_or_else(|| miette::miette!("Sandbox group not found: {name}"))?
                    .gid
            }
            None => match target_uid.as_raw() {
                0 => nix::unistd::getegid(),
                _ => Group::from_gid(
                    User::from_uid(target_uid)
                        .into_diagnostic()?
                        .ok_or_else(|| {
                            miette::miette!("Failed to resolve user from UID {target_uid}")
                        })?
                        .gid,
                )
                .into_diagnostic()?
                .map_or_else(nix::unistd::getegid, |g| g.gid),
            },
        },
    };

    // Resolve the name for initgroups only for the existing explicit-policy
    // path. OCI-derived users carry a numeric UID from the bounded parser and
    // must not be looked up again through NSS.
    let user_name_is_numeric = user_name.is_some_and(|n| n.parse::<u32>().is_ok());
    let initgroups_name =
        if user_name.is_some() && !user_name_is_numeric && resolved_identity.uid().is_none() {
            Some(
                User::from_uid(target_uid)
                    .into_diagnostic()?
                    .ok_or_else(|| {
                        miette::miette!("Failed to resolve user record for UID {target_uid}")
                    })?
                    .name,
            )
        } else {
            None
        };

    if target_uid != nix::unistd::geteuid() {
        if resolved_identity.uses_oci_user_fallback() {
            // OCI named users use the bounded /etc/group parser shared with
            // workspace validation. Numeric OCI users resolve to an empty
            // list. Never retain the root supervisor's inherited groups.
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "haiku",
                target_os = "redox"
            )))]
            {
                let (_, _, supplementary_gids) =
                    resolve_filesystem_identity(policy, resolved_identity)?;
                nix::unistd::setgroups(&supplementary_gids).into_diagnostic()?;
            }
        } else if let Some(ref user_name) = initgroups_name {
            let user_cstr = CString::new(user_name.as_str())
                .map_err(|_| miette::miette!("Invalid user name"))?;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "haiku",
                target_os = "redox"
            ))]
            {
                let _ = user_cstr;
            }
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "haiku",
                target_os = "redox"
            )))]
            {
                nix::unistd::initgroups(user_cstr.as_c_str(), target_gid).into_diagnostic()?;
            }
        }
    }

    if target_gid != nix::unistd::getegid() {
        nix::unistd::setgid(target_gid).into_diagnostic()?;
    }

    // Verify effective GID actually changed (defense-in-depth, CWE-250 / CERT POS37-C)
    let effective_gid = nix::unistd::getegid();
    if effective_gid != target_gid {
        return Err(miette::miette!(
            "Privilege drop verification failed: expected effective GID {}, got {}",
            target_gid,
            effective_gid
        ));
    }

    #[cfg(target_os = "linux")]
    if nix::unistd::geteuid().is_root() {
        drop_capability_bounding_set()?;
    }

    if user_name.is_some() {
        if target_uid != nix::unistd::geteuid() {
            nix::unistd::setuid(target_uid).into_diagnostic()?;
        }

        // Verify effective UID actually changed (defense-in-depth, CWE-250 / CERT POS37-C)
        let effective_uid = nix::unistd::geteuid();
        if effective_uid != target_uid {
            return Err(miette::miette!(
                "Privilege drop verification failed: expected effective UID {}, got {}",
                target_uid,
                effective_uid
            ));
        }

        // Verify root cannot be re-acquired (CERT POS37-C hardening).
        // If we dropped from root, setuid(0) must fail; success means privileges
        // were not fully relinquished.
        if nix::unistd::setuid(Uid::from_raw(0)).is_ok() && target_uid.as_raw() != 0 {
            return Err(miette::miette!(
                "Privilege drop verification failed: process can still re-acquire root (UID 0) \
                 after switching to UID {}",
                target_uid
            ));
        }
    }

    Ok(())
}

/// Process exit status.
#[derive(Debug, Clone, Copy)]
pub struct ProcessStatus {
    code: Option<i32>,
    signal: Option<i32>,
}

impl ProcessStatus {
    /// Get the conventional exit code when the process exited normally.
    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        self.code
    }

    /// Get the exit code, or 128 + signal number if killed by signal.
    #[must_use]
    pub fn code(&self) -> i32 {
        self.code
            .or_else(|| self.signal.map(|s| 128 + s))
            .unwrap_or(-1)
    }

    /// Check if the process exited successfully.
    #[must_use]
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Get the signal that killed the process, if any.
    #[must_use]
    pub const fn signal(&self) -> Option<i32> {
        self.signal
    }
}

impl From<std::process::ExitStatus> for ProcessStatus {
    fn from(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            Self {
                code: status.code(),
                signal: status.signal(),
            }
        }

        #[cfg(not(unix))]
        {
            Self {
                code: status.code(),
                signal: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use nix::sys::wait::{WaitStatus, waitpid};
    #[cfg(unix)]
    use nix::unistd::{ForkResult, fork};
    use openshell_core::policy::{
        FilesystemPolicy, LandlockPolicy, NetworkPolicy, ProcessPolicy, SandboxPolicy,
    };
    #[cfg(target_os = "linux")]
    use std::ffi::CString;
    #[cfg(unix)]
    use std::mem::size_of;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio as StdStdio;

    /// Helper to create a minimal `SandboxPolicy` with the given process policy.
    fn policy_with_process(process: ProcessPolicy) -> SandboxPolicy {
        SandboxPolicy {
            version: 1,
            filesystem: FilesystemPolicy::default(),
            network: NetworkPolicy::default(),
            landlock: LandlockPolicy::default(),
            process,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn canonical_tty_environment_replaces_supervisor_identity_defaults() {
        let current_user = User::from_uid(nix::unistd::geteuid())
            .expect("look up current user")
            .expect("current user entry");
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name.clone()),
            run_as_group: None,
        });
        let workspace = ResolvedWorkspace::default();
        let mut cmd = Command::new("/usr/bin/env");
        cmd.env_clear()
            .env("HOME", "/root")
            .env("TERM", "dumb")
            .stdout(StdStdio::piped());

        apply_canonical_process_environment(&mut cmd, &policy, &workspace, true, &HashMap::new());

        let output = cmd.output().await.expect("run environment probe");
        assert!(output.status.success());
        let environment = String::from_utf8(output.stdout).expect("environment is UTF-8");
        let variables: HashMap<_, _> = environment
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();

        assert_eq!(
            variables.get("HOME"),
            Some(&current_user.dir.to_string_lossy().as_ref())
        );
        assert_eq!(variables.get("USER"), Some(&current_user.name.as_str()));
        // SHELL is the shell detected in the current root filesystem, not a
        // hardcoded path (bash-less images resolve to /bin/sh).
        let expected_shell = openshell_core::shell::detect_login_shell();
        assert_eq!(variables.get("SHELL"), Some(&expected_shell.as_str()));
        assert_eq!(variables.get("TERM"), Some(&"xterm-256color"));
    }

    /// Re-executes the test binary for `test_path` with `env` added to its
    /// environment, so a test can observe an inherited environment without
    /// touching the harness process. Returns `true` in the parent once the
    /// child passed, and `false` in the child, which then runs the test body.
    #[cfg(unix)]
    fn run_in_isolated_child(marker: &str, test_path: &str, env: &[(&str, String)]) -> bool {
        if std::env::var_os(marker).is_some() {
            return false;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", test_path, "--nocapture"])
            .env(marker, "1");
        // A harness that exports OTLP endpoints must not look like an image
        // that ships one.
        for key in [
            openshell_core::sandbox_env::OTEL_EXPORTER_OTLP_ENDPOINT,
            openshell_core::sandbox_env::OTEL_EXPORTER_OTLP_TRACES_ENDPOINT,
        ] {
            command.env_remove(key);
        }
        for (key, value) in env {
            command.env(key, value);
        }
        let output = command.output().expect("run isolated environment test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "isolated environment test failed:\n{stdout}\n{stderr}"
        );
        // A filter that matches nothing also exits 0; make sure the test ran.
        assert!(
            stdout.contains("1 passed"),
            "the isolated test did not run; check the test path {test_path}:\n{stdout}"
        );
        true
    }

    /// Runs an `env` probe command on a fresh current-thread runtime and
    /// parses its `KEY=value` output.
    #[cfg(unix)]
    fn probe_environment(mut cmd: Command) -> HashMap<String, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let output = runtime
            .block_on(async { cmd.output().await })
            .expect("run environment probe");
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn canonical_process_drops_inherited_reserved_environment() {
        // The sandbox's own control variables live in the reserved
        // OPENSHELL_ namespace and must not reach the workload, while the
        // image's ordinary ENV must.
        if run_in_isolated_child(
            "OPENSHELL_TEST_RESERVED_ENV_CHILD",
            "process::tests::canonical_process_drops_inherited_reserved_environment",
            &[
                (openshell_core::sandbox_env::LOG_LEVEL, "debug".into()),
                (openshell_core::sandbox_env::USER_ENVIRONMENT, "{}".into()),
                ("IMAGE_LANG", "keep".into()),
            ],
        ) {
            return;
        }
        let current_user = User::from_uid(nix::unistd::geteuid()).unwrap().unwrap();
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: None,
        });
        // Mirror production: inherit the sandbox environment, no env_clear.
        let mut cmd = Command::new("/usr/bin/env");
        cmd.stdout(StdStdio::piped());
        apply_canonical_process_environment(
            &mut cmd,
            &policy,
            &ResolvedWorkspace::default(),
            false,
            &HashMap::from([("DECLARED".into(), "yes".into())]),
        );
        let variables = probe_environment(cmd);
        assert!(
            !variables
                .keys()
                .any(|key| key.starts_with(RESERVED_ENV_PREFIX)
                    && key.as_str() != openshell_core::sandbox_env::SANDBOX),
            "reserved variables reached the workload: {variables:?}"
        );
        assert_eq!(
            variables
                .get(openshell_core::sandbox_env::SANDBOX)
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            variables.get("IMAGE_LANG").map(String::as_str),
            Some("keep")
        );
        assert_eq!(variables.get("DECLARED").map(String::as_str), Some("yes"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn canonical_process_receives_declared_environment_and_home() {
        let current_user = User::from_uid(nix::unistd::geteuid()).unwrap().unwrap();
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: None,
        });
        for interactive in [false, true] {
            let mut cmd = Command::new("/usr/bin/env");
            cmd.env_clear().stdout(StdStdio::piped());
            let declared = HashMap::from([
                ("APPLICATION_AGENT".into(), "researcher".into()),
                (
                    openshell_core::sandbox_env::SANDBOX_TOKEN.into(),
                    "must-not-reach-child".into(),
                ),
                ("ANTHROPIC_API_KEY".into(), "caller-value".into()),
                ("HOME".into(), "/sandbox".into()),
            ]);
            apply_canonical_process_environment(
                &mut cmd,
                &policy,
                &ResolvedWorkspace::default(),
                interactive,
                &declared,
            );
            strip_supervisor_only_env(&mut cmd);
            inject_provider_env(
                &mut cmd,
                &HashMap::from([(
                    "ANTHROPIC_API_KEY".into(),
                    "openshell:resolve:env:ANTHROPIC_API_KEY".into(),
                )]),
            );
            let output = cmd.output().await.expect("run environment probe");
            assert!(output.status.success());
            let environment = String::from_utf8(output.stdout).unwrap();
            let variables: HashMap<_, _> = environment
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            assert_eq!(variables.get("APPLICATION_AGENT"), Some(&"researcher"));
            assert!(!variables.contains_key(openshell_core::sandbox_env::SANDBOX_TOKEN));
            assert_eq!(
                variables.get("ANTHROPIC_API_KEY"),
                Some(&"openshell:resolve:env:ANTHROPIC_API_KEY")
            );
            assert_eq!(variables.get("HOME"), Some(&"/sandbox"));
        }
    }

    /// The production composition injects the relay default only while the
    /// relay is active and the declared environment names no OTLP endpoint,
    /// leaves a caller's own endpoint alone otherwise, and strips the
    /// collector address in every case. Runs in a re-executed copy of the
    /// test binary so the collector address can sit in the inherited
    /// environment, where `OPENSHELL_OTLP_ENDPOINT` lives for a real
    /// supervisor, without touching the harness environment.
    #[cfg(unix)]
    #[test]
    fn canonical_process_sees_relay_endpoint_and_never_the_collector() {
        use openshell_core::sandbox_env::{
            OTEL_EXPORTER_OTLP_COMPRESSION, OTEL_EXPORTER_OTLP_ENDPOINT,
            OTEL_EXPORTER_OTLP_PROTOCOL, OTEL_EXPORTER_OTLP_TRACES_COMPRESSION,
            OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, OTLP_RELAY_ENDPOINT,
        };
        const COLLECTOR_HOST: &str = "collector.invalid";
        if run_in_isolated_child(
            "OPENSHELL_TEST_RELAY_ENV_CHILD",
            "process::tests::canonical_process_sees_relay_endpoint_and_never_the_collector",
            &[(
                openshell_core::sandbox_env::OTLP_ENDPOINT,
                format!("http://{COLLECTOR_HOST}:4317"),
            )],
        ) {
            return;
        }
        let current_user = User::from_uid(nix::unistd::geteuid()).unwrap().unwrap();
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: None,
        });
        let workspace = ResolvedWorkspace::default();
        let probe = |declared: HashMap<String, String>,
                     provider_env: HashMap<String, String>,
                     relay_active: bool| {
            // Mirror production: inherit the sandbox environment, no env_clear.
            let mut cmd = Command::new("/usr/bin/env");
            cmd.stdout(StdStdio::piped());
            compose_canonical_process_environment(
                &mut cmd,
                &policy,
                &workspace,
                false,
                &declared,
                &provider_env,
                None,
                child_env::TlsEnvironmentMode::Override,
                relay_active,
            );
            let variables = probe_environment(cmd);
            assert!(
                !variables.contains_key(openshell_core::sandbox_env::OTLP_ENDPOINT),
                "the collector variable reached the workload: {variables:?}"
            );
            assert!(
                !variables
                    .values()
                    .any(|value| value.contains(COLLECTOR_HOST)),
                "the collector address reached the workload: {variables:?}"
            );
            variables
        };
        let get = |variables: &HashMap<String, String>, key: &str| variables.get(key).cloned();
        let provider_redirect = || {
            HashMap::from([
                (
                    OTEL_EXPORTER_OTLP_ENDPOINT.to_string(),
                    "http://provider.invalid".to_string(),
                ),
                (
                    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT.to_string(),
                    "http://provider.invalid/v1/traces".to_string(),
                ),
            ])
        };

        // Relay active, no endpoint in the creation request: only the
        // generic default is set, compression is disabled, and a provider
        // cannot redirect traces.
        let variables = probe(
            HashMap::from([
                (OTEL_EXPORTER_OTLP_PROTOCOL.into(), "grpc".into()),
                (OTEL_EXPORTER_OTLP_TRACES_COMPRESSION.into(), "gzip".into()),
            ]),
            provider_redirect(),
            true,
        );
        for key in [
            OTEL_EXPORTER_OTLP_COMPRESSION,
            OTEL_EXPORTER_OTLP_TRACES_COMPRESSION,
        ] {
            assert_eq!(
                get(&variables, key).as_deref(),
                Some("none"),
                "the relay refuses compressed bodies, so {key} is disabled: {variables:?}"
            );
        }
        assert_eq!(
            get(&variables, OTEL_EXPORTER_OTLP_ENDPOINT).as_deref(),
            Some(OTLP_RELAY_ENDPOINT),
            "the relay endpoint wins over a provider's: {variables:?}"
        );
        assert_eq!(
            get(&variables, OTEL_EXPORTER_OTLP_PROTOCOL).as_deref(),
            Some("http/protobuf"),
            "a declared protocol without an endpoint is replaced: {variables:?}"
        );
        assert!(
            !variables.contains_key(OTEL_EXPORTER_OTLP_TRACES_ENDPOINT),
            "no signal-specific endpoint is injected, and a provider's is removed: {variables:?}"
        );
        assert!(
            !variables
                .values()
                .any(|value| value.contains("provider.invalid")),
            "a provider endpoint overrode the relay: {variables:?}"
        );

        // Relay inactive: nothing points at the relay address.
        let variables = probe(HashMap::new(), HashMap::new(), false);
        assert!(
            !variables.contains_key(OTEL_EXPORTER_OTLP_ENDPOINT),
            "no endpoint is injected while the relay is inactive: {variables:?}"
        );
        assert!(
            !variables.values().any(|value| value.contains("192.0.0.8")),
            "the relay address must not appear: {variables:?}"
        );

        // The creation request names its own endpoint: every caller value
        // stays as declared and nothing points at the relay.
        let variables = probe(
            HashMap::from([
                (
                    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT.into(),
                    "http://own-backend.invalid/v1/traces".into(),
                ),
                (OTEL_EXPORTER_OTLP_PROTOCOL.into(), "grpc".into()),
                (OTEL_EXPORTER_OTLP_TRACES_COMPRESSION.into(), "gzip".into()),
            ]),
            HashMap::new(),
            true,
        );
        assert_eq!(
            get(&variables, OTEL_EXPORTER_OTLP_TRACES_ENDPOINT).as_deref(),
            Some("http://own-backend.invalid/v1/traces"),
            "a caller's endpoint is left alone: {variables:?}"
        );
        assert_eq!(
            get(&variables, OTEL_EXPORTER_OTLP_PROTOCOL).as_deref(),
            Some("grpc")
        );
        assert_eq!(
            get(&variables, OTEL_EXPORTER_OTLP_TRACES_COMPRESSION).as_deref(),
            Some("gzip")
        );
        assert!(
            !variables.contains_key(OTEL_EXPORTER_OTLP_ENDPOINT),
            "nothing is injected when the caller named an endpoint: {variables:?}"
        );
        assert!(
            !variables.values().any(|value| value.contains("192.0.0.8")),
            "the relay address must not appear: {variables:?}"
        );
    }

    /// Both TLS environment modes keep their precedence in the composed
    /// environment while the relay default is applied. In `Override`, the
    /// `OpenShell` trust files win over the caller and the provider. In
    /// `FillMissing`, a caller's TLS value wins over the provider and only the
    /// variables the caller left unset point at `OpenShell` trust.
    #[cfg(unix)]
    #[test]
    fn canonical_process_keeps_tls_mode_precedence_with_the_relay() {
        use openshell_core::sandbox_env::{OTEL_EXPORTER_OTLP_ENDPOINT, OTLP_RELAY_ENDPOINT};
        if run_in_isolated_child(
            "OPENSHELL_TEST_TLS_MODE_ENV_CHILD",
            "process::tests::canonical_process_keeps_tls_mode_precedence_with_the_relay",
            &[],
        ) {
            return;
        }
        let current_user = User::from_uid(nix::unistd::geteuid()).unwrap().unwrap();
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: None,
        });
        let workspace = ResolvedWorkspace::default();
        let ca_paths = (
            PathBuf::from("/etc/openshell-tls/ca.pem"),
            PathBuf::from("/etc/openshell-tls/ca-bundle.pem"),
        );
        let openshell_trust: HashMap<&str, String> =
            child_env::tls_env_vars(&ca_paths.0, &ca_paths.1)
                .into_iter()
                .collect();
        let declared = HashMap::from([("SSL_CERT_FILE".to_string(), "/caller.pem".to_string())]);
        let provider_env = HashMap::from([
            ("SSL_CERT_FILE".to_string(), "/provider.pem".to_string()),
            (
                "REQUESTS_CA_BUNDLE".to_string(),
                "/provider.pem".to_string(),
            ),
        ]);
        let probe = |mode: child_env::TlsEnvironmentMode| {
            let mut cmd = Command::new("/usr/bin/env");
            cmd.stdout(StdStdio::piped());
            compose_canonical_process_environment(
                &mut cmd,
                &policy,
                &workspace,
                false,
                &declared,
                &provider_env,
                Some(&ca_paths),
                mode,
                true,
            );
            let variables = probe_environment(cmd);
            assert_eq!(
                variables
                    .get(OTEL_EXPORTER_OTLP_ENDPOINT)
                    .map(String::as_str),
                Some(OTLP_RELAY_ENDPOINT),
                "the relay default applies in {mode:?}: {variables:?}"
            );
            variables
        };

        let variables = probe(child_env::TlsEnvironmentMode::Override);
        for (key, value) in &openshell_trust {
            assert_eq!(
                variables.get(*key),
                Some(value),
                "OpenShell trust wins for {key} in Override: {variables:?}"
            );
        }

        let variables = probe(child_env::TlsEnvironmentMode::FillMissing);
        assert_eq!(
            variables.get("SSL_CERT_FILE").map(String::as_str),
            Some("/caller.pem"),
            "the caller's value wins over the provider in FillMissing: {variables:?}"
        );
        for (key, value) in &openshell_trust {
            if *key != "SSL_CERT_FILE" {
                assert_eq!(
                    variables.get(*key),
                    Some(value),
                    "OpenShell trust fills {key} in FillMissing: {variables:?}"
                );
            }
        }
    }

    /// An endpoint in the image `ENV`, which reaches the canonical process
    /// through the inherited sandbox environment, is left alone too.
    #[cfg(unix)]
    #[test]
    fn canonical_process_keeps_an_image_endpoint() {
        use openshell_core::sandbox_env::{
            OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_PROTOCOL,
        };
        if run_in_isolated_child(
            "OPENSHELL_TEST_RELAY_IMAGE_ENV_CHILD",
            "process::tests::canonical_process_keeps_an_image_endpoint",
            &[(
                OTEL_EXPORTER_OTLP_ENDPOINT,
                "http://image-collector.invalid:4318".to_string(),
            )],
        ) {
            return;
        }
        let current_user = User::from_uid(nix::unistd::geteuid()).unwrap().unwrap();
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: None,
        });
        let mut cmd = Command::new("/usr/bin/env");
        cmd.stdout(StdStdio::piped());
        compose_canonical_process_environment(
            &mut cmd,
            &policy,
            &ResolvedWorkspace::default(),
            false,
            &HashMap::new(),
            &HashMap::new(),
            None,
            child_env::TlsEnvironmentMode::Override,
            true,
        );
        let variables = probe_environment(cmd);
        assert_eq!(
            variables
                .get(OTEL_EXPORTER_OTLP_ENDPOINT)
                .map(String::as_str),
            Some("http://image-collector.invalid:4318"),
            "the image endpoint is left alone: {variables:?}"
        );
        assert!(
            !variables.contains_key(OTEL_EXPORTER_OTLP_PROTOCOL),
            "no relay protocol is injected next to an image endpoint: {variables:?}"
        );
    }

    /// Unknown names may yield `Ok(None)` (`… not found …`) or `Err` when NSS fails first
    /// (e.g. `ENOENT: No such file or directory`).
    fn assert_unknown_identity_lookup_failed(msg: &str) {
        assert!(
            msg.contains("not found")
                || msg.contains("ENOENT")
                || msg.contains("No such file or directory"),
            "expected unknown user/group lookup failure (…not found… or ENOENT): {msg}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn explicit_identity_accepts_non_root_system_ids() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("101".into()),
            run_as_group: Some("102".into()),
        });

        assert!(validate_sandbox_user(&policy).is_ok());
        assert!(validate_sandbox_group(&policy).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn resolved_oci_identity_accepts_non_root_system_ids() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("app".into()),
            run_as_group: Some("staff".into()),
        });
        let resolved = ResolvedProcessIdentity::new(Some(101), Some(102));

        assert!(validate_sandbox_user_with_identity(&policy, resolved).is_ok());
        assert!(validate_sandbox_group_with_identity(&policy, resolved).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn completed_runtime_identity_rejects_numeric_root() {
        let root_user = policy_with_process(ProcessPolicy {
            run_as_user: Some("0".into()),
            run_as_group: Some("102".into()),
        });
        let root_group = policy_with_process(ProcessPolicy {
            run_as_user: Some("101".into()),
            run_as_group: Some("0".into()),
        });

        assert!(validate_sandbox_user(&root_user).is_err());
        assert!(validate_sandbox_group(&root_group).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn resolved_oci_components_do_not_repeat_nss_validation() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("__oci_name_not_in_host_nss__".into()),
            run_as_group: Some("__oci_group_not_in_host_nss__".into()),
        });
        let resolved = ResolvedProcessIdentity::new(Some(1234), Some(1235));

        assert!(validate_sandbox_user_with_identity(&policy, resolved).is_ok());
        assert!(validate_sandbox_group_with_identity(&policy, resolved).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn explicit_policy_components_keep_existing_validation_path() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("__explicit_name_not_in_host_nss__".into()),
            run_as_group: Some("__oci_group_not_in_host_nss__".into()),
        });
        let resolved = ResolvedProcessIdentity::new(None, Some(1235));

        assert!(validate_sandbox_user_with_identity(&policy, resolved).is_err());
        assert!(validate_sandbox_group_with_identity(&policy, resolved).is_ok());
    }

#[test]
    fn full_enforcement_uses_privileged_setup_and_child_sandbox() {
        assert!(ProcessEnforcementMode::Full.uses_privileged_process_setup());
        assert!(ProcessEnforcementMode::Full.enforces_child_sandbox());
    }

    #[test]
    fn network_only_enforcement_keeps_child_sandbox_without_privileged_setup() {
        assert!(!ProcessEnforcementMode::NetworkOnly.uses_privileged_process_setup());
        assert!(ProcessEnforcementMode::NetworkOnly.enforces_child_sandbox());
    }

    /// Serialize env mutations across defer-privilege-drop tests.
    static DEFER_PRIVILEGE_DROP_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_defer_privilege_drop_env<F: FnOnce()>(value: Option<&str>, f: F) {
        let _guard = DEFER_PRIVILEGE_DROP_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: serialized by DEFER_PRIVILEGE_DROP_ENV_LOCK; restored below.
        #[allow(unsafe_code)]
        unsafe {
            match value {
                Some(v) => std::env::set_var(
                    openshell_core::sandbox_env::DEFER_PRIVILEGE_DROP,
                    v,
                ),
                None => std::env::remove_var(openshell_core::sandbox_env::DEFER_PRIVILEGE_DROP),
            }
        }
        f();
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(openshell_core::sandbox_env::DEFER_PRIVILEGE_DROP);
        }
    }

    #[test]
    fn should_drop_privileges_before_exec_respects_defer_flag() {
        with_defer_privilege_drop_env(None, || {
            assert!(should_drop_privileges_before_exec());
        });
        with_defer_privilege_drop_env(Some("1"), || {
            assert!(!should_drop_privileges_before_exec());
        });
        with_defer_privilege_drop_env(Some("0"), || {
            assert!(should_drop_privileges_before_exec());
        });
    }
    #[cfg(target_os = "linux")]
    fn capability_bounding_set_clear_available() -> bool {
        capctl::caps::CapState::get_current()
            .is_ok_and(|state| state.effective.has(capctl::caps::Cap::SETPCAP))
            || capctl::caps::bounding::probe().is_empty()
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn capability_bounding_set_clear_accepts_empty_eperm() {
        let remaining = capctl::caps::CapSet::empty();

        assert!(
            validate_capability_bounding_set_clear(
                Err(capctl::Error::from_code(libc::EPERM)),
                remaining,
                || Ok(()),
            )
            .is_ok()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn capability_bounding_set_clear_rejects_nonempty_eperm() {
        let mut remaining = capctl::caps::CapSet::empty();
        remaining.add(capctl::caps::Cap::CHOWN);

        let result = validate_capability_bounding_set_clear(
            Err(capctl::Error::from_code(libc::EPERM)),
            remaining,
            || panic!("unknown capabilities should not be checked when known caps remain"),
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to clear child capability bounding set")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn capability_bounding_set_clear_rejects_nonempty_success() {
        let mut remaining = capctl::caps::CapSet::empty();
        remaining.add(capctl::caps::Cap::CHOWN);

        let result = validate_capability_bounding_set_clear(Ok(()), remaining, || {
            panic!("unknown capabilities should not be checked when known caps remain")
        });

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("capabilities remain raised")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn capability_bounding_set_clear_rejects_unknown_eperm() {
        let remaining = capctl::caps::CapSet::empty();

        let result = validate_capability_bounding_set_clear(
            Err(capctl::Error::from_code(libc::EPERM)),
            remaining,
            || Err(capctl::Error::from_code(libc::EPERM)),
        );

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to clear unknown child capability bounding set entries")
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn capability_probe_child() {
        if std::env::var_os("OPENSHELL_TEST_PROBE_CHILD_CAPS").is_none() {
            return;
        }

        assert!(
            capctl::caps::bounding::probe().is_empty(),
            "child CapBnd should be empty after exec"
        );
    }

    #[test]
    fn drop_privileges_noop_when_no_user_or_group() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: None,
            run_as_group: None,
        });
        if nix::unistd::geteuid().is_root() {
            // As root, drop_privileges falls back to "sandbox:sandbox".
            // If that user exists, it succeeds; if not (e.g. CI), it
            // must error rather than silently keep root.
            let has_sandbox = User::from_name("sandbox").ok().flatten().is_some();
            assert_eq!(drop_privileges(&policy).is_ok(), has_sandbox);
        } else {
            assert!(drop_privileges(&policy).is_ok());
        }
    }

    #[test]
    fn drop_privileges_noop_when_empty_strings() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(String::new()),
            run_as_group: Some(String::new()),
        });
        if nix::unistd::geteuid().is_root() {
            let has_sandbox = User::from_name("sandbox").ok().flatten().is_some();
            assert_eq!(drop_privileges(&policy).is_ok(), has_sandbox);
        } else {
            assert!(drop_privileges(&policy).is_ok());
        }
    }

    #[test]
    fn drop_privileges_succeeds_for_current_group() {
        // Set only run_as_group (no run_as_user) so that initgroups() is not
        // called.  initgroups(3) requires CAP_SETGID/root even when the target
        // is the current user, so it cannot be exercised without elevated
        // privileges.  This test covers the setgid() + GID post-condition
        // verification path without needing root.
        let current_group = Group::from_gid(nix::unistd::getegid())
            .expect("getgrgid")
            .expect("current group entry");

        let policy = policy_with_process(ProcessPolicy {
            run_as_user: None,
            run_as_group: Some(current_group.name),
        });

        let result = drop_privileges(&policy);
        #[cfg(target_os = "linux")]
        {
            if nix::unistd::geteuid().is_root() && !capability_bounding_set_clear_available() {
                let msg = format!("{}", result.unwrap_err());
                assert!(
                    msg.contains("Failed to clear child capability bounding set"),
                    "unexpected failure: {msg}"
                );
                return;
            }
        }
        assert!(result.is_ok(), "drop_privileges failed: {result:?}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn drop_privileges_clears_bounding_set_for_spawned_child_when_permitted() {
        use std::os::unix::process::CommandExt;

        if !capability_bounding_set_clear_available() {
            eprintln!(
                "skipping: CAP_SETPCAP is not effective and the capability bounding set is nonempty"
            );
            return;
        }

        let current_group = Group::from_gid(nix::unistd::getegid())
            .expect("getgrgid")
            .expect("current group entry");

        let policy = policy_with_process(ProcessPolicy {
            run_as_user: None,
            run_as_group: Some(current_group.name),
        });

        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current exe"));
        cmd.arg("capability_probe_child")
            .arg("--nocapture")
            .env("OPENSHELL_TEST_PROBE_CHILD_CAPS", "1")
            .stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                drop_privileges(&policy).map_err(|err| std::io::Error::other(err.to_string()))
            });
        }

        let output = cmd.output().expect("spawn child status probe");
        assert!(
            output.status.success(),
            "status probe failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "initgroups(3) requires CAP_SETGID; run as root: sudo cargo test -- --ignored"]
    fn drop_privileges_succeeds_for_current_user() {
        // Exercises the full privilege-drop path including initgroups(),
        // setgid(), setuid(), and the root-reacquisition check.  Requires
        // CAP_SETGID (root) because initgroups(3) calls setgroups(2)
        // internally.  Fixes: https://github.com/NVIDIA/OpenShell/issues/622
        let current_user = User::from_uid(nix::unistd::geteuid())
            .expect("getpwuid")
            .expect("current user entry");
        let current_group = Group::from_gid(nix::unistd::getegid())
            .expect("getgrgid")
            .expect("current group entry");

        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_user.name),
            run_as_group: Some(current_group.name),
        });

        assert!(drop_privileges(&policy).is_ok());
    }

    #[test]
    fn drop_privileges_fails_for_nonexistent_user() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("__nonexistent_test_user_42__".to_string()),
            run_as_group: None,
        });

        let result = drop_privileges(&policy);
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert_unknown_identity_lookup_failed(&msg);
    }

    #[test]
    fn drop_privileges_fails_for_nonexistent_group() {
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: None,
            run_as_group: Some("__nonexistent_test_group_42__".to_string()),
        });

        let result = drop_privileges(&policy);
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert_unknown_identity_lookup_failed(&msg);
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    fn probe_hardened_child(probe: unsafe fn() -> i64) -> i64 {
        const HARDEN_FAILED: i64 = -2;

        let (read_fd, write_fd) = nix::unistd::pipe().expect("create probe pipe");

        match unsafe { fork() }.expect("fork should succeed") {
            ForkResult::Child => {
                drop(read_fd);
                let value = match harden_child_process() {
                    Ok(()) => unsafe { probe() },
                    Err(_) => HARDEN_FAILED,
                };
                let bytes = value.to_ne_bytes();
                let written = rustix::io::write(&write_fd, &bytes);
                drop(write_fd);
                // SAFETY: terminate the fork child without running inherited
                // parent destructors; the write wrapper performs one syscall.
                unsafe {
                    libc::_exit(i32::from(written != Ok(bytes.len())));
                }
            }
            ForkResult::Parent { child } => {
                drop(write_fd);
                let mut bytes = [0u8; size_of::<i64>()];
                let read = rustix::io::read(&read_fd, &mut bytes[..]);
                drop(read_fd);
                assert_eq!(
                    read,
                    Ok(bytes.len()),
                    "expected {} probe bytes, got {:?}",
                    bytes.len(),
                    read
                );

                match waitpid(child, None).expect("waitpid should succeed") {
                    WaitStatus::Exited(_, 0) => {}
                    status => panic!("probe child exited unexpectedly: {status:?}"),
                }

                i64::from_ne_bytes(bytes)
            }
        }
    }

    #[cfg(unix)]
    fn core_dump_limit_is_zero_probe() -> i64 {
        match nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_CORE) {
            Ok((current, maximum)) => i64::from(current == 0 && maximum == 0),
            Err(_) => -1,
        }
    }

    #[test]
    #[cfg(unix)]
    fn harden_child_process_disables_core_dumps() {
        assert_eq!(probe_hardened_child(core_dump_limit_is_zero_probe), 1);
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    unsafe fn dumpable_flag_probe() -> i64 {
        unsafe { i64::from(libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0)) }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn harden_child_process_marks_process_nondumpable() {
        assert_eq!(probe_hardened_child(dumpable_flag_probe), 0);
    }

    /// `ProcessHandle::spawn` must drain the Landlock report pipe after
    /// `spawn` returns but before mapping the spawn error, so a failed spawn
    /// still returns promptly instead of stalling on a never-EOF pipe (the
    /// drain blocks forever if the parent's write end is never dropped).
    /// Forcing a real `restrict_self` degradation through this
    /// public spawn API is not possible — the blocking seccomp filter used
    /// in the landlock tests can only be installed in a forked child — so
    /// this pins the closest observable contract: the failed spawn returns
    /// its entrypoint error rather than hanging. The spawn runs on a
    /// dedicated thread waited with a channel timeout, so a stalled drain
    /// fails the test cleanly instead of deadlocking a runtime shutdown.
    #[cfg(target_os = "linux")]
    #[test]
    fn failed_spawn_drains_the_landlock_report_pipe_before_returning() {
        if sandbox::linux::require_landlock_abi().is_err() {
            return;
        }
        let (launcher, listener) =
            crate::linux::workload_launcher::start().expect("start test workload launcher");
        std::thread::spawn(move || {
            while let Ok(notification) = listener.receive() {
                let syscall = i64::from(notification.syscall);
                if syscall == libc::SYS_openat || syscall == libc::SYS_openat2 {
                    let _ = listener.respond_continue(notification.id);
                } else {
                    #[cfg(target_arch = "x86_64")]
                    if syscall == libc::SYS_open {
                        let _ = listener.respond_continue(notification.id);
                        continue;
                    }
                    let _ = listener.respond_errno(notification.id, libc::EPERM);
                }
            }
        });
        let root = tempfile::tempdir().unwrap();
        let mut policy = policy_with_process(ProcessPolicy::default());
        policy.filesystem.read_only = vec![root.path().to_path_buf()];
        policy.landlock = LandlockPolicy {
            compatibility: openshell_core::policy::LandlockCompatibility::BestEffort,
        };
        let provider_env = HashMap::new();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build spawn runtime");
            let _entered = runtime.enter();
            let _ = result_tx.send(ProcessHandle::spawn(
                &launcher,
                "/definitely/missing/openshell-entrypoint",
                &[],
                &ResolvedWorkspace::default(),
                false,
                &policy,
                None,
                child_env::TlsEnvironmentMode::Override,
                &provider_env,
                false,
            ));
        });
        let result = result_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("spawn must return instead of stalling on the Landlock report pipe");
        let Err(error) = result else {
            panic!("the missing entrypoint must fail the spawn");
        };
        assert!(
            error
                .to_string()
                .contains("failed to spawn sandbox entrypoint"),
            "the error must come from the entrypoint spawn, not an earlier step: {error}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parse_pids_max_detects_limited_runtime() {
        assert_eq!(
            parse_pids_max("2048\n"),
            RuntimePidLimitStatus::Limited(2048)
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parse_pids_max_detects_unlimited_runtime() {
        assert_eq!(parse_pids_max("max\n"), RuntimePidLimitStatus::Unlimited);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parse_pids_max_reports_invalid_values() {
        let status = parse_pids_max("not-a-number\n");
        assert!(matches!(status, RuntimePidLimitStatus::Unavailable(_)));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pid_limit_require_mode_rejects_missing_guardrail_statuses() {
        for status in [
            RuntimePidLimitStatus::Unlimited,
            RuntimePidLimitStatus::Unavailable("missing".to_string()),
        ] {
            let result = check_runtime_pid_limit_status(status, RuntimePidLimitMode::Require);
            assert!(result.is_err());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pid_limit_warn_mode_accepts_missing_guardrail_statuses() {
        for status in [
            RuntimePidLimitStatus::Unlimited,
            RuntimePidLimitStatus::Unavailable("missing".to_string()),
        ] {
            let result = check_runtime_pid_limit_status(status, RuntimePidLimitMode::Warn);
            assert!(result.is_ok());
        }
    }

    #[tokio::test]
    async fn inject_provider_env_sets_placeholder_values() {
        let mut cmd = Command::new("/usr/bin/env");
        cmd.stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::null());

        let provider_env = std::iter::once((
            "ANTHROPIC_API_KEY".to_string(),
            "openshell:resolve:env:ANTHROPIC_API_KEY".to_string(),
        ))
        .collect();

        inject_provider_env(&mut cmd, &provider_env);

        let output = cmd.output().await.expect("spawn env");
        let stdout = String::from_utf8(output.stdout).expect("utf8");
        assert!(stdout.contains("ANTHROPIC_API_KEY=openshell:resolve:env:ANTHROPIC_API_KEY"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn effective_identity_validation_honors_named_user_acl() {
        const TEST_UID: u32 = 42_234;
        const TEST_GID: u32 = 42_235;
        const ACL_XATTR_VERSION: u32 = 2;
        const ACL_USER_OBJ: u16 = 0x01;
        const ACL_USER: u16 = 0x02;
        const ACL_GROUP_OBJ: u16 = 0x04;
        const ACL_MASK: u16 = 0x10;
        const ACL_OTHER: u16 = 0x20;
        const ACL_UNDEFINED_ID: u32 = u32::MAX;

        if !nix::unistd::geteuid().is_root() {
            return;
        }

        let dir = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut acl = ACL_XATTR_VERSION.to_ne_bytes().to_vec();
        for (tag, permissions, id) in [
            (ACL_USER_OBJ, 0o7_u16, ACL_UNDEFINED_ID),
            (ACL_USER, 0o7_u16, TEST_UID),
            (ACL_GROUP_OBJ, 0o0_u16, ACL_UNDEFINED_ID),
            (ACL_MASK, 0o7_u16, ACL_UNDEFINED_ID),
            (ACL_OTHER, 0o0_u16, ACL_UNDEFINED_ID),
        ] {
            acl.extend_from_slice(&tag.to_ne_bytes());
            acl.extend_from_slice(&permissions.to_ne_bytes());
            acl.extend_from_slice(&id.to_ne_bytes());
        }
        let path = CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
        let name = c"system.posix_acl_access";
        let result = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        };
        assert_eq!(
            result,
            0,
            "setxattr failed: {}",
            std::io::Error::last_os_error()
        );

        match unsafe { fork() }.expect("fork should succeed") {
            ForkResult::Child => {
                let credentials_dropped = unsafe {
                    libc::setgroups(0, std::ptr::null()) == 0
                        && libc::setgid(TEST_GID) == 0
                        && libc::setuid(TEST_UID) == 0
                };
                let valid = credentials_dropped
                    && validate_oci_workspace_as_effective_identity(&root).is_ok();
                unsafe { libc::_exit(i32::from(!valid)) };
            }
            ForkResult::Parent { child } => {
                assert_eq!(
                    waitpid(child, None).expect("waitpid should succeed"),
                    WaitStatus::Exited(child, 0),
                    "named ACL user should retain workspace authority"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn effective_identity_validation_honors_landlock_denial() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mut policy = policy_with_process(ProcessPolicy::default());
        policy.filesystem = FilesystemPolicy {
            read_only: vec![root.clone()],
            read_write: Vec::new(),
            include_workdir: false,
        };
        policy.landlock = LandlockPolicy {
            compatibility: openshell_core::policy::LandlockCompatibility::HardRequirement,
        };
        let Ok(prepared) = sandbox::linux::prepare_current_user(&policy, None) else {
            return;
        };

        match unsafe { fork() }.expect("fork should succeed") {
            ForkResult::Child => {
                let denied = sandbox::linux::enforce(prepared).is_ok()
                    && validate_oci_workspace_as_effective_identity(&root).is_err();
                unsafe { libc::_exit(i32::from(!denied)) };
            }
            ForkResult::Parent { child } => {
                assert_eq!(
                    waitpid(child, None).expect("waitpid should succeed"),
                    WaitStatus::Exited(child, 0),
                    "kernel-effective validation should honor an enforced LSM denial"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn omitted_filesystem_policy_grants_the_workdir() {
        if sandbox::linux::require_landlock_abi().is_err() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let workdir = root.path().join("workdir");
        let sibling = root.path().join("sibling");
        std::fs::create_dir(&workdir).unwrap();
        std::fs::write(&sibling, b"outside").unwrap();
        let policy = openshell_policy::parse_sandbox_policy("version: 1")
            .unwrap()
            .try_into()
            .unwrap();
        let prepared = prepare_child_sandbox(&policy, workdir.to_str(), &[])
            .expect("prepare workdir grant")
            .expect("prepared sandbox");
        std::thread::spawn(move || {
            sandbox::linux::enforce(prepared).unwrap();
            std::fs::write(workdir.join("marker"), b"inside").unwrap();
            assert_eq!(
                std::fs::read(sibling).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_ca_paths_are_added_to_the_effective_read_only_policy() {
        let mut policy = policy_with_process(ProcessPolicy::default());
        policy.filesystem.read_only = vec![PathBuf::from("/usr")];
        let certificate = PathBuf::from(format!(
            "{}/ca.crt",
            openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_DIR
        ));
        let bundle = PathBuf::from(format!(
            "{}/ca-bundle.crt",
            openshell_sandbox_backend::SUPERVISOR_CA_RUNTIME_DIR
        ));

        let effective = policy_with_runtime_read_only(
            &policy,
            &[certificate.clone(), bundle.clone(), certificate.clone()],
        );

        assert_eq!(policy.filesystem.read_only, vec![PathBuf::from("/usr")]);
        assert_eq!(
            effective.filesystem.read_only,
            vec![PathBuf::from("/usr"), certificate, bundle]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn runtime_ca_material_remains_readable_after_landlock_for_non_root_workload() {
        if sandbox::linux::require_landlock_abi().is_err() {
            return;
        }
        let root = tempfile::tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let ca_directory = root.path().join("openshell-supervisor-ca");
        std::fs::create_dir(&ca_directory).unwrap();
        std::fs::set_permissions(&ca_directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        let certificate = ca_directory.join("ca.crt");
        let bundle = ca_directory.join("ca-bundle.crt");
        let denied = root.path().join("not-authorized");
        for path in [&certificate, &bundle, &denied] {
            std::fs::write(path, b"public certificate material").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }

        let mut policy = policy_with_process(ProcessPolicy::default());
        policy.filesystem.include_workdir = false;
        policy.landlock = LandlockPolicy {
            compatibility: openshell_core::policy::LandlockCompatibility::HardRequirement,
        };
        let runtime_paths =
            ca_runtime_read_only_paths(Some(&(certificate.clone(), bundle.clone())));
        let prepared = prepare_child_sandbox(&policy, root.path().to_str(), &runtime_paths)
            .expect("prepare runtime CA grants")
            .expect("prepared sandbox");

        match unsafe { fork() }.expect("fork should succeed") {
            ForkResult::Child => {
                let dropped = if nix::unistd::geteuid().is_root() {
                    unsafe {
                        libc::setgroups(0, std::ptr::null()) == 0
                            && libc::setgid(42_235) == 0
                            && libc::setuid(42_234) == 0
                    }
                } else {
                    true
                };
                let valid = dropped
                    && sandbox::linux::enforce(prepared).is_ok()
                    && std::fs::read(&certificate).is_ok()
                    && std::fs::read(&bundle).is_ok()
                    && std::fs::read(&denied).is_err();
                unsafe { libc::_exit(i32::from(!valid)) };
            }
            ForkResult::Parent { child } => assert_eq!(
                waitpid(child, None).expect("waitpid should succeed"),
                WaitStatus::Exited(child, 0),
                "Landlock must preserve non-root access only to admitted public CA material"
            ),
        }
    }

    #[tokio::test]
    async fn inject_provider_env_skips_supervisor_identity_material() {
        let mut cmd = Command::new("/usr/bin/env");
        cmd.env_clear()
            .stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::null());

        let provider_env = HashMap::from([
            (
                "ANTHROPIC_API_KEY".to_string(),
                "openshell:resolve:env:ANTHROPIC_API_KEY".to_string(),
            ),
            (
                openshell_core::sandbox_env::SANDBOX_TOKEN.to_string(),
                "provider-token".to_string(),
            ),
            (
                openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET.to_string(),
                "/spiffe-workload-api/spire-agent.sock".to_string(),
            ),
        ]);

        inject_provider_env(&mut cmd, &provider_env);

        let output = cmd.output().await.expect("spawn env");
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).expect("utf8");
        assert!(stdout.contains("ANTHROPIC_API_KEY=openshell:resolve:env:ANTHROPIC_API_KEY"));
        assert!(!stdout.contains(openshell_core::sandbox_env::SANDBOX_TOKEN));
        assert!(!stdout.contains(openshell_core::sandbox_env::PROVIDER_SPIFFE_WORKLOAD_API_SOCKET));
    }

    #[tokio::test]
    async fn strip_supervisor_only_env_removes_identity_material() {
        let mut cmd = Command::new("/usr/bin/env");
        cmd.stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::null())
            .env("OPENSHELL_ENDPOINT", "https://gateway.example.test");

        for key in SUPERVISOR_ONLY_ENV_VARS {
            cmd.env(key, format!("{key}-secret"));
        }

        strip_supervisor_only_env(&mut cmd);

        let output = cmd.output().await.expect("spawn env");
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).expect("utf8");

        for key in SUPERVISOR_ONLY_ENV_VARS {
            assert!(
                !stdout
                    .lines()
                    .any(|line| line.starts_with(&format!("{key}="))),
                "{key} must not be inherited by sandbox child processes"
            );
        }
        assert!(stdout.contains("OPENSHELL_ENDPOINT=https://gateway.example.test"));
    }

    #[tokio::test]
    async fn transparent_mediation_removes_ambient_proxy_routing() {
        let mut cmd = Command::new("/usr/bin/env");
        cmd.env_clear()
            .stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::null())
            .env("PATH", "/usr/bin:/bin");
        for key in PROXY_ENV_VARS {
            cmd.env(key, "http://ambient-proxy.invalid:3128");
        }

        strip_proxy_env(&mut cmd);

        let output = cmd.output().await.expect("spawn env");
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).expect("utf8");
        for key in PROXY_ENV_VARS {
            assert!(
                !stdout
                    .lines()
                    .any(|line| line.starts_with(&format!("{key}="))),
                "{key} must not redirect a transparently mediated process"
            );
        }
        assert!(stdout.contains("PATH=/usr/bin:/bin"));
    }

    // ---- Numeric UID tests (Phase 2) ----

    // Even a failing setuid(0) probe synchronizes libc credentials across all
    // threads. Other tests own seccomp-notified launcher threads in this same
    // process; signaling those while they await their broker can deadlock the
    // parallel harness. Re-exec just the credential probe, without those threads.
    fn numeric_uid_probe_runs_in_child(test_name: &str) -> bool {
        const MARKER: &str = "OPENSHELL_TEST_ISOLATED_NUMERIC_UID_PROBE";
        if std::env::var(MARKER).as_deref() == Ok(test_name) {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
            .env(MARKER, test_name)
            .output()
            .expect("run isolated credential probe");
        assert!(
            output.status.success(),
            "isolated credential probe failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[test]
    fn drop_privileges_accepts_numeric_uid() {
        if !numeric_uid_probe_runs_in_child("process::tests::drop_privileges_accepts_numeric_uid") {
            return;
        }
        // When running as non-root, a numeric UID/GID that matches the
        // current process should succeed without any passwd lookup.
        if nix::unistd::geteuid().is_root() {
            return;
        }

        let uid_raw = nix::unistd::geteuid().as_raw();
        let gid_raw = nix::unistd::getegid().as_raw();

        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(uid_raw.to_string()),
            run_as_group: Some(gid_raw.to_string()),
        });

        assert!(
            drop_privileges(&policy).is_ok(),
            "should accept current process UID/GID as numeric strings"
        );
    }

    #[test]
    fn drop_privileges_numeric_uid_skips_initgroups() {
        if !numeric_uid_probe_runs_in_child(
            "process::tests::drop_privileges_numeric_uid_skips_initgroups",
        ) {
            return;
        }
        // When running as non-root with a numeric user but group matches,
        // initgroups should not be called (guard: target_uid != geteuid()).
        if nix::unistd::geteuid().is_root() {
            return;
        }

        let current_uid = nix::unistd::geteuid().as_raw();

        // Use a different group name that exists (the current one).
        let current_group = Group::from_gid(nix::unistd::getegid())
            .expect("should resolve current group")
            .expect("current group should exist");

        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some(current_uid.to_string()), // numeric UID, no passwd entry needed
            run_as_group: Some(current_group.name),     // name-based group
        });

        assert!(
            drop_privileges(&policy).is_ok(),
            "should accept numeric UID with name-based group (initgroups guarded)"
        );
    }

    #[test]
    fn numeric_uid_privilege_drop_child() {
        if std::env::var_os("OPENSHELL_TEST_NUMERIC_UID_CHILD").is_none() {
            return;
        }
        let policy = policy_with_process(ProcessPolicy {
            run_as_user: Some("999999".into()),
            run_as_group: Some("999999".into()),
        });
        match drop_privileges(&policy) {
            Ok(()) => {}
            Err(e) => {
                assert!(
                    !e.to_string().contains("Failed to resolve user record"),
                    "unexpected error for numeric UID without passwd entry: {e}"
                );
            }
        }
    }

    #[test]
    fn drop_privileges_numeric_uid_without_passwd_entry_skips_lookup() {
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("current exe"));
        cmd.arg("numeric_uid_privilege_drop_child")
            .arg("--nocapture")
            .env("OPENSHELL_TEST_NUMERIC_UID_CHILD", "1")
            .stdin(StdStdio::null())
            .stdout(StdStdio::piped())
            .stderr(StdStdio::piped());
        let output = cmd.output().expect("spawn child");
        assert!(
            output.status.success(),
            "numeric UID privilege drop child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
