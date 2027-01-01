/*
 *
 *    Copyright (c) 2026-2027 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

//! A common module for setting up the connectedhomeip repo

use std::cell::Cell;
use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{self, Context};

use log::{debug, info, warn};

/// The default Git reference to use for the Chip repository.
///
/// Keep it on the release that the IDL and `DEFAULT_MATTER_SPEC_VERSION` are at.
pub const CHIP_DEFAULT_GITREF: &str = "3bcdd56ba54fb88b2afb4bfef575014671df7aa7"; // `v1.6.1.0`

/// Local patches applied to the checked-out Chip tree after every checkout.
///
/// Each entry is `(name, unified diff)`. The diffs fix *upstream test* bugs
/// that rs-matter would otherwise have to skip or retry around, or drop CI
/// variants that describe a device we do not run; they are not workarounds for
/// rs-matter behaviour. Every patch carries, in its own preamble, what it
/// changes and why. A bug fix is meant to be dropped once the equivalent fix
/// lands upstream and `CHIP_DEFAULT_GITREF` moves past it.
///
/// Application is best-effort and idempotent, see [`ChipBuilder::apply_chip_patches`].
const CHIP_PATCHES: &[(&str, &str)] = &[
    (
        "groupcast-reset-before-mutation",
        include_str!("../../patches/chip/groupcast-reset-before-mutation.patch"),
    ),
    (
        "onoff-drop-cooktop-variant",
        include_str!("../../patches/chip/onoff-drop-cooktop-variant.patch"),
    ),
];

/// The tooling that is checked for presence in the command line
const REQUIRED_TOOLING: &[&str] = &[
    "bash",
    "git",
    "gcc",
    "g++",
    "pkg-config",
    "ninja",
    "cmake",
    "unzip",
    "gn",
    "python3",
    "pip3",
    // Needed by the `ot-br-posix` build (`ChipBuilder::build_otbr`).
    "protoc",
];

/// The Debian/Ubuntu-specific packages that need to be installed
const REQUIRED_PACKAGES: &[&str] = &[
    "git",
    "gcc",
    "g++",
    "pkg-config",
    "ninja-build",
    "cmake",
    "unzip",
    "gn",
    "python3",
    "python3-pip",
    "python3-venv",
    "python3-dev",
    "libgirepository1.0-dev",
    "libcairo2-dev",
    "libreadline-dev",
    "libssl-dev",
    "libdbus-1-dev",
    // Provides the `dbus-daemon` binary. The BLE test suite runs `bluezoo` on a
    // private bus rather than the system one, so it needs the daemon itself and
    // not just the `-dev` headers above.
    "dbus",
    "libglib2.0-dev",
    "libavahi-client-dev",
    // Required by `pyscard` (built as part of the CHIP Python wheel):
    // provides `libpcsclite.pc` and `<winscard.h>` (in /usr/include/PCSC/).
    "libpcsclite-dev",
    // Required by `ot-commissioner`, which `chip-tool` pulls in transitively
    // for Thread commissioning: provides `<event2/event.h>`. Note the runtime
    // `libevent-2.1` is usually present already — it is the `-dev` headers that
    // are missing, and without them the failure appears deep inside the ninja
    // build of `chip-tool` rather than at dependency-check time.
    "libevent-dev",
    // Required by the `ot-br-posix` build (`ChipBuilder::build_otbr`): its
    // D-Bus API (`-DOTBR_DBUS=ON`) pulls in `src/proto`, whose CMakeLists
    // does `find_package(Protobuf REQUIRED)`.
    "libprotobuf-dev",
    "protobuf-compiler",
    // Provides `setcap`/`getcap`, used by the thread suite to grant
    // `otbr-agent` the file capabilities it needs to run unprivileged.
    "libcap2-bin",
];

/// Execute command with stderr always surpressed
pub fn run_command(cmd: &mut Command, print_cmd_output: bool) -> anyhow::Result<()> {
    run_command_with(cmd, print_cmd_output, false)
}

fn run_command_with(
    cmd: &mut Command,
    print_cmd_output: bool,
    suppress_err: bool,
) -> anyhow::Result<()> {
    debug!("Running: {cmd:?}");

    let cmd = cmd.stdin(Stdio::null());

    // When not echoing the command output live, capture its stdout to a temp
    // file rather than discarding it, so that on failure we can surface it.
    // The integration-test runner (`run_python_test.py`) funnels the test
    // script's own stdout/stderr — including Python tracebacks — into *its*
    // stdout; discarding it (as a plain `Stdio::null()` did) leaves a failing
    // test with no diagnostic output at all, which is especially painful in
    // CI where the failure can't be reproduced locally.
    let mut captured_stdout = None;
    if !print_cmd_output {
        let path = env::temp_dir().join(format!("xtask-cmd-stdout-{}.log", std::process::id()));
        let file = File::create(&path)
            .with_context(|| format!("Failed to create capture file: {}", path.display()))?;
        cmd.stdout(Stdio::from(file));
        captured_stdout = Some(path);
    }

    if suppress_err {
        cmd.stderr(Stdio::null());
    }

    let status = cmd
        .status()
        .with_context(|| format!("Failed to execute command: {cmd:?}"))?;

    if !status.success() {
        // Surface the captured stdout (if any) so the failure is diagnosable
        // both locally and in the CI artifact (which `tee`s xtask's output).
        if let Some(path) = &captured_stdout {
            if let Ok(out) = fs::read_to_string(path) {
                let out = out.trim_end();
                if !out.is_empty() {
                    eprintln!("----- captured command stdout (on failure) -----");
                    eprintln!("{out}");
                    eprintln!("----- end captured command stdout -----");
                }
            }
        }
        if let Some(path) = captured_stdout {
            let _ = fs::remove_file(path);
        }
        anyhow::bail!("Command failed with status: {status}");
    }

    if let Some(path) = captured_stdout {
        let _ = fs::remove_file(path);
    }

    Ok(())
}

pub struct ChipBuilder {
    chip_dir: PathBuf,
    print_cmd_output: bool,
    /// Set by `setup_chip` when the checkout's HEAD actually moved (the tracked
    /// branch advanced, or the ref was switched). Dependent rebuilds (chip-tool
    /// / the example apps via `out/` cleaning, and the Python wheel) consult it
    /// so they refresh against the new sources instead of trusting their
    /// "already built / already installed" probes.
    checkout_changed: Cell<bool>,
}

impl ChipBuilder {
    pub fn new(chip_dir: PathBuf, print_cmd_output: bool) -> Self {
        Self {
            chip_dir,
            print_cmd_output,
            checkout_changed: Cell::new(false),
        }
    }

    /// The current `HEAD` commit of the chip checkout, or `None` if it can't be
    /// determined (e.g. the repo doesn't exist yet).
    fn git_head(&self, chip_dir: &Path) -> Option<String> {
        let out = Command::new("git")
            .current_dir(chip_dir)
            .arg("rev-parse")
            .arg("HEAD")
            .stderr(Stdio::null())
            .output()
            .ok()?;

        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    pub fn print_tooling(&self) -> anyhow::Result<()> {
        let tooling = REQUIRED_TOOLING.to_vec().join(" ");

        warn!("Printing required system tools for Chip integration tests");
        info!("{tooling}");

        println!("{tooling}");

        Ok(())
    }

    pub fn print_packages(&self) -> anyhow::Result<()> {
        let packages = REQUIRED_PACKAGES.to_vec().join(" ");

        warn!("Printing required Debian/Ubuntu system packages for Chip integration tests");
        info!("{packages}");

        println!("{packages}");

        Ok(())
    }

    pub fn chip_dir(&self) -> &Path {
        &self.chip_dir
    }

    /// Path of the `chip-tool` binary, relative to the Chip root.
    pub const CHIP_TOOL: &'static str = "out/host/chip-tool";
    /// Path of the `chip-all-clusters-app` binary, relative to the Chip root.
    pub const ALL_CLUSTERS_APP: &'static str = "out/all-clusters/chip-all-clusters-app";
    /// Path of the `chip-ota-provider-app` binary, relative to the Chip root.
    pub const OTA_PROVIDER_APP: &'static str = "out/ota-provider/chip-ota-provider-app";
    /// Path of the `chip-ota-requestor-app` binary, relative to the Chip root.
    pub const OTA_REQUESTOR_APP: &'static str = "out/ota-requestor/chip-ota-requestor-app";

    /// Absolute path of the `chip-tool` binary.
    pub fn chip_tool_path(&self) -> PathBuf {
        self.chip_dir.join(Self::CHIP_TOOL)
    }

    /// Absolute path of the `chip-all-clusters-app` binary.
    pub fn all_clusters_app_path(&self) -> PathBuf {
        self.chip_dir.join(Self::ALL_CLUSTERS_APP)
    }

    /// Absolute path of the `chip-ota-provider-app` binary.
    pub fn ota_provider_app_path(&self) -> PathBuf {
        self.chip_dir.join(Self::OTA_PROVIDER_APP)
    }

    /// Absolute path of the `chip-ota-requestor-app` binary.
    pub fn ota_requestor_app_path(&self) -> PathBuf {
        self.chip_dir.join(Self::OTA_REQUESTOR_APP)
    }

    /// Path of the `otbr-agent` binary, relative to the Chip root. Built out of
    /// the `ot-br-posix` submodule vendored in the Chip checkout, with the same
    /// cmake configuration Chip's own CI uses for its Thread jobs.
    pub const OTBR_AGENT: &'static str =
        "third_party/ot-br-posix/repo/build/otbr/src/agent/otbr-agent";
    /// Path of the `ot-ctl` binary (the OpenThread CLI client for a running
    /// `otbr-agent`), produced by the same `ot-br-posix` build. Nothing in
    /// the harness calls it — it is the operator's tool for poking the
    /// suite's Thread stack by hand (`sudo ot-ctl state`, `dataset active`,
    /// ...), hence deliberately kept reachable.
    #[allow(dead_code)]
    pub const OT_CTL: &'static str =
        "third_party/ot-br-posix/repo/build/otbr/third_party/openthread/repo/src/posix/ot-ctl";
    /// Path of the *simulation* `ot-rcp` binary, relative to the Chip root.
    /// An RCP whose 802.15.4 radio is OpenThread's simulation platform: all
    /// sim nodes on the host mesh over localhost UDP, so `otbr-agent` can run
    /// a real Thread stack with no radio hardware.
    pub const OT_RCP_SIM: &'static str =
        "third_party/openthread/repo/build/simulation/examples/apps/ncp/ot-rcp";

    /// Absolute path of the `otbr-agent` binary.
    pub fn otbr_agent_path(&self) -> PathBuf {
        self.chip_dir.join(Self::OTBR_AGENT)
    }

    /// Absolute path of the `ot-ctl` binary.
    #[allow(dead_code)]
    pub fn ot_ctl_path(&self) -> PathBuf {
        self.chip_dir.join(Self::OT_CTL)
    }

    /// Absolute path of the simulation `ot-rcp` binary.
    pub fn ot_rcp_sim_path(&self) -> PathBuf {
        self.chip_dir.join(Self::OT_RCP_SIM)
    }

    /// Build the chip_tool binary.
    ///
    /// Handles Chip repo setup if required and acitvates the Chip
    /// environment for building
    pub fn build_chip_tool(
        &self,
        chip_gitref: Option<&str>,
        force_rebuild: bool,
    ) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        self.setup_chip(chip_dir, chip_gitref, force_rebuild)?;

        // Build chip-tool if not cached or force rebuild
        let chip_tool_path = self.chip_tool_path();
        if !chip_tool_path.exists() || force_rebuild {
            warn!("Building `chip-tool`...");

            self.build_example("examples/chip-tool", Self::out_dir(Self::CHIP_TOOL))?;
        } else {
            info!("Using existing chip-tool build");
        }

        Ok(())
    }

    /// The gn output directory holding `binary_path`, i.e. everything up to the
    /// final path component.
    ///
    /// Every example gets its own output directory. `gn gen <dir>` writes an
    /// `args.gn` and a `build.ninja` describing exactly one example's target
    /// graph, so pointing two examples at the same directory makes each build
    /// re-generate over the other's configuration: the previously built binary
    /// is left behind with no rule that can refresh it, and switching back and
    /// forth re-compiles the world every time.
    fn out_dir(binary_path: &str) -> &str {
        Path::new(binary_path)
            .parent()
            .and_then(|dir| dir.to_str())
            .expect("binary paths are `<out-dir>/<binary>`")
    }

    /// Build and install the CHIP Python "matter" wheel into the
    /// pigweed venv that `scripts/activate.sh` already sets up, plus the
    /// runtime requirements that the `MatterBaseTest`-style scripts in
    /// `src/python_testing/` import (zeroconf, ifaddr, mobly, …). Both
    /// happen in a single `scripts/build_python.sh` call so we stay
    /// aligned with how CHIP's own CI bootstraps the venv — no
    /// hand-rolled `pip install` lines that would drift from upstream's
    /// dependency list.
    ///
    /// Required by `scripts/tests/run_python_test.py`, whose imports
    /// (`matter.testing.metadata`, `matter.testing.tasks`) come from
    /// the wheel built by `scripts/build_python.sh`, and by the test
    /// scripts themselves (e.g. CADMIN tests pull in `mdns_discovery`,
    /// which imports `zeroconf`).
    ///
    /// Idempotent: if both the wheel and the python_testing requirements
    /// are already importable in the venv, this is a no-op (unless
    /// `force_rebuild` is set).
    pub fn build_python_wheel(&self, force_rebuild: bool) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        let venv_dir = chip_dir.join(".environment/pigweed-venv");
        if !venv_dir.exists() {
            anyhow::bail!(
                "Pigweed venv not found at {}; run `cargo xtask itest-setup` first.",
                venv_dir.display(),
            );
        }

        // Probe the wheel, a representative pytest dep (`zeroconf`), and
        // `nest_asyncio` (see the explicit install below). If any is missing we
        // re-run `build_python.sh` (idempotent with `-c no`) and re-install
        // `nest_asyncio`.
        let probe = Command::new(venv_dir.join("bin/python3"))
            .arg("-c")
            .arg("import matter.testing.metadata, matter.testing.tasks, zeroconf, nest_asyncio")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        // Also rebuild when the checkout moved (the wheel is generated from the
        // chip sources, so a tip bump can make the installed wheel stale even
        // though the probe imports still succeed).
        if !force_rebuild
            && !self.checkout_changed.get()
            && probe.map(|s| s.success()).unwrap_or(false)
        {
            info!("CHIP Python wheel and test requirements already installed in pigweed venv");
            return Ok(());
        }

        warn!("Building CHIP Python wheel (this may take several minutes)...");

        // `build_python.sh` starts with `ensurepip --upgrade`, which replaces an
        // older pip and thereby removes `bin/pip`, as `ensurepip` only installs
        // `bin/pip3`. The venv of an earlier build, such as one from the CI cache,
        // has an older pip. Upgrade it here, so that the script leaves it alone and
        // the alias below survives.
        run_command_with(
            Command::new(venv_dir.join("bin/python3"))
                .current_dir(chip_dir)
                .args(["-m", "ensurepip", "--upgrade"]),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        // Uninstall what `build_python.sh` does not replace in the venv of an earlier
        // build. This succeeds also for a package that is not installed.
        //
        // - `hypercorn`: the script patches it once installed, and fails if it is
        //   already patched
        // - the CHIP wheels: their version is always the same, so pip keeps the
        //   installed ones, which may be from another CHIP ref
        run_command_with(
            Command::new(venv_dir.join("bin/python3"))
                .current_dir(chip_dir)
                .args(["-m", "pip", "uninstall", "-y"])
                .args([
                    "hypercorn",
                    "matter-clusters",
                    "matter-core",
                    "matter-repl",
                    "matter-testing",
                ]),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        // `build_python.sh` hard-codes `<venv>/bin/pip`, but on Ubuntu 24.04 /
        // Python 3.12 the pigweed venv ends up with `bin/pip3` and no bare
        // `bin/pip`, so that step dies with exit 127 ("No such file or
        // directory"). Since we now (re)run `build_python.sh` more eagerly (on a
        // checkout bump, or to (re)install requirements), make sure the alias
        // exists first — this affects CI on the same OS just as much as a local
        // box. Best-effort and idempotent.
        //
        // `unix`-gated: the chip integration tests only run on Linux/macOS (the
        // C++ SDK doesn't build on Windows), but `xtask` itself should still
        // compile there for its other commands, so the Unix-only `symlink` API
        // must not be referenced unconditionally.
        #[cfg(unix)]
        {
            let pip = venv_dir.join("bin/pip");
            let pip3 = venv_dir.join("bin/pip3");
            if !pip.exists() && pip3.exists() {
                info!("Creating missing `bin/pip` -> `bin/pip3` alias in the pigweed venv");
                let _ = fs::remove_file(&pip); // clear any dangling symlink first
                std::os::unix::fs::symlink("pip3", &pip)
                    .with_context(|| format!("Failed to symlink {}", pip.display()))?;
            }
        }

        // `-i <venv>` installs the wheel into the existing venv; `-c no`
        // keeps the venv (preserves mobly etc.) instead of recreating it.
        // `--include_pytest_deps yes` pulls in `scripts/tests/requirements.txt`
        // and `src/python_testing/requirements.txt` (zeroconf, ifaddr, …) —
        // matches what CHIP CI does so the venv ends up with the same set of
        // packages the upstream test scripts assume. Note that this requires
        // `libpcsclite-dev` on the host (already listed in `REQUIRED_PACKAGES`)
        // because `pyscard` in those requirements builds a native extension
        // against `<winscard.h>`.
        // `run_in_build_env.sh` sources `activate.sh` first so that
        // `python`, `gn`, `ninja` etc. are on PATH.
        let runner = chip_dir.join("scripts/run_in_build_env.sh");
        let cmd_line = "./scripts/build_python.sh -i .environment/pigweed-venv -c no -d false --include_pytest_deps yes";

        // PW_ACTIVATE_SKIP_CHECKS=1 bypasses the `pw doctor` health check in
        // activate.sh which fails when the `pw` CLI isn't on PATH (e.g. when
        // bazelisk is absent). The PATH/PYTHONPATH setup that precedes the
        // check in activate.sh is still applied, so gn/ninja remain usable.
        //
        // Note: if this step fails in CI, temporarily flip the third arg to
        // `false` (or re-run with `-v`) to surface stderr — the wheel build
        // has many native deps and errors are otherwise invisible.
        run_command_with(
            Command::new(&runner)
                .current_dir(chip_dir)
                .env("PW_ACTIVATE_SKIP_CHECKS", "1")
                .arg(cmd_line),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        // `src/python_testing/TC_OPCREDS_3_8.py` does a top-level
        // `import nest_asyncio`, but `nest_asyncio` is declared in *no* CHIP
        // requirements file (`src/python_testing/requirements.txt`,
        // `scripts/tests/requirements.txt`, …). It only ever resolved because
        // it was pulled in transitively (via `ipykernel`); when the v1.5-branch
        // advances, CI's `hashFiles`-keyed cache is invalidated and the venv is
        // rebuilt from those requirements *without* `nest_asyncio`, so the test
        // crashes at import with `ModuleNotFoundError`. Install it explicitly so
        // the venv doesn't depend on a transitive accident. Idempotent (pip is a
        // no-op when already satisfied).
        run_command_with(
            Command::new(venv_dir.join("bin/python3"))
                .current_dir(chip_dir)
                .arg("-m")
                .arg("pip")
                .arg("install")
                .arg("nest_asyncio"),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        // Re-probe rather than trust the build's exit status: `build_python.sh`
        // can return 0 while its `pip install` of the freshly built wheels
        // silently fails, leaving a venv without `matter.testing`. That then
        // surfaces much later as every Python test failing with
        // `ModuleNotFoundError`, which reads like a product regression instead
        // of a setup failure. Fail here, where the cause is obvious.
        let verify = Command::new(venv_dir.join("bin/python3"))
            .arg("-c")
            .arg("import matter.testing.metadata, matter.testing.tasks, zeroconf, nest_asyncio")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        if !verify.map(|s| s.success()).unwrap_or(false) {
            anyhow::bail!(
                "`build_python.sh` completed but the CHIP Python wheel is not importable from {}. \
                 Re-run with `-v` to surface the build's stderr.",
                venv_dir.display(),
            );
        }

        info!("CHIP Python wheel and test requirements installed successfully");

        Ok(())
    }

    /// Build the chip_all_clusters_app binary.
    ///
    /// Handles Chip repo setup if required and acitvates the Chip
    /// environment for building
    pub fn build_chip_all_clusters_app(
        &self,
        chip_gitref: Option<&str>,
        force_rebuild: bool,
    ) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        self.setup_chip(chip_dir, chip_gitref, force_rebuild)?;

        // Build chip-all-clusters-app if not cached or force rebuild
        let app_path = self.all_clusters_app_path();
        if !app_path.exists() || force_rebuild {
            warn!("Building chip-all-clusters-app...");

            self.build_example(
                "examples/all-clusters-app/linux",
                Self::out_dir(Self::ALL_CLUSTERS_APP),
            )?;
        } else {
            info!("Using existing chip-all-clusters-app build");
        }

        Ok(())
    }

    /// Build the `chip-ota-provider-app` binary (the CHIP OTA Software Update
    /// Provider example). Used as the counterpart node for OTA integration tests
    /// where rs-matter plays the Requestor.
    pub fn build_chip_ota_provider_app(
        &self,
        chip_gitref: Option<&str>,
        force_rebuild: bool,
    ) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        self.setup_chip(chip_dir, chip_gitref, force_rebuild)?;

        let app_path = self.ota_provider_app_path();
        if !app_path.exists() || force_rebuild {
            warn!("Building chip-ota-provider-app...");

            self.build_example(
                "examples/ota-provider-app/linux",
                Self::out_dir(Self::OTA_PROVIDER_APP),
            )?;
        } else {
            info!("Using existing chip-ota-provider-app build");
        }

        Ok(())
    }

    /// Build the `chip-ota-requestor-app` binary (the CHIP OTA Software Update
    /// Requestor example). Used as the counterpart node for OTA integration tests
    /// where rs-matter plays the Provider.
    pub fn build_chip_ota_requestor_app(
        &self,
        chip_gitref: Option<&str>,
        force_rebuild: bool,
    ) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        self.setup_chip(chip_dir, chip_gitref, force_rebuild)?;

        let app_path = self.ota_requestor_app_path();
        if !app_path.exists() || force_rebuild {
            warn!("Building chip-ota-requestor-app...");

            self.build_example(
                "examples/ota-requestor-app/linux",
                Self::out_dir(Self::OTA_REQUESTOR_APP),
            )?;
        } else {
            info!("Using existing chip-ota-requestor-app build");
        }

        Ok(())
    }

    /// Build `otbr-agent` + `ot-ctl` (from the vendored `ot-br-posix`
    /// submodule) and the simulation `ot-rcp` (from the vendored `openthread`
    /// submodule). Together they let the Thread integration suite run a real
    /// Thread stack with no radio hardware; a real RCP dongle replaces only
    /// the `ot-rcp` piece, via the radio URL.
    ///
    /// The cmake invocations mirror Chip CI's "Build OpenThread dependencies
    /// for commissioning tests" step (`.github/workflows/tests.yaml`), so the
    /// binaries match what upstream's own Thread jobs run against. Both build
    /// trees live inside the Chip checkout, so the CI cache picks them up.
    pub fn build_otbr(&self, chip_gitref: Option<&str>, force_rebuild: bool) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        self.setup_chip(chip_dir, chip_gitref, force_rebuild)?;

        if !self.otbr_agent_path().exists() || force_rebuild {
            warn!("Building otbr-agent + ot-ctl (this may take several minutes)...");

            // Deliberately a PLAIN shell, not `run_in_build_env.sh`: the
            // otbr build needs only system cmake/ninja/git, and the pigweed
            // environment carries its own (newer) `protoc`, which cmake's
            // `FindProtobuf` then pairs with the *system* libprotobuf headers
            // — the generated `.pb.cc` files include
            // `google/protobuf/runtime_version.h`, which those headers do not
            // have. Outside the env, system protoc and system headers match.
            //
            // `OT_POSIX_SETTINGS_PATH='"tmp"'` (a *relative* path, quoted for
            // the C preprocessor) is upstream's CI value: the agent stores its
            // Thread settings under `<cwd>/tmp`, which keeps runs hermetic as
            // long as the agent is started from a scratch directory.
            //
            // The daemon-socket basename moves from its `/run/openthread-%s`
            // default to `/tmp`: the suite runs `otbr-agent` as a regular
            // user (with `cap_net_admin` file capabilities rather than root —
            // see `OtbrEnv`), and `/run` is not writable for it. The value is
            // a `#ifndef` default with no cmake option of its own, hence the
            // compiler-flag override; `ot-ctl` picks the same header up, so
            // client and daemon agree on the path.
            let cmd_line = r#"cd third_party/ot-br-posix/repo && \
                git submodule update --init --recursive --depth 1 && \
                PLATFORM=Linux ./script/cmake-build \
                -DBUILD_TESTING=OFF \
                -DCMAKE_BUILD_TYPE=Debug \
                -DOTBR_BORDER_ROUTING=ON \
                -DOTBR_DBUS=ON \
                -DOTBR_MDNS=openthread \
                -DOTBR_VENDOR_NAME=MatterTest \
                -DOTBR_PRODUCT_NAME=MatterTest \
                -DOT_POSIX_SETTINGS_PATH='"tmp"' \
                -DCMAKE_C_FLAGS='-DOPENTHREAD_POSIX_CONFIG_DAEMON_SOCKET_BASENAME=\"/tmp/openthread-%s\"' \
                -DCMAKE_CXX_FLAGS='-DOPENTHREAD_POSIX_CONFIG_DAEMON_SOCKET_BASENAME=\"/tmp/openthread-%s\"' \
                -DOT_FIREWALL=OFF \
                -DOT_LOG_LEVEL=INFO \
                -DOT_TREL=OFF"#;

            run_command_with(
                Command::new("bash")
                    .current_dir(chip_dir)
                    .arg("-c")
                    .arg(cmd_line),
                self.print_cmd_output,
                !self.print_cmd_output,
            )?;

            if !self.otbr_agent_path().exists() {
                anyhow::bail!(
                    "`ot-br-posix` build completed but `otbr-agent` is not at {}",
                    self.otbr_agent_path().display()
                );
            }
        } else {
            info!("Using existing otbr-agent build");
        }

        if !self.ot_rcp_sim_path().exists() || force_rebuild {
            warn!("Building simulation ot-rcp...");

            // Plain shell for the same reason as the otbr-agent build above.
            let cmd_line = r#"cd third_party/openthread/repo && \
                ./script/cmake-build simulation \
                -DBUILD_TESTING=OFF \
                -DOT_BUILD_GTEST=OFF \
                -DOT_FTD=OFF \
                -DOT_MTD=OFF \
                -DOT_RCP=ON \
                -DOT_APP_CLI=OFF \
                -DOT_APP_NCP=OFF \
                -DOT_APP_RCP=ON"#;

            run_command_with(
                Command::new("bash")
                    .current_dir(chip_dir)
                    .arg("-c")
                    .arg(cmd_line),
                self.print_cmd_output,
                !self.print_cmd_output,
            )?;

            if !self.ot_rcp_sim_path().exists() {
                anyhow::bail!(
                    "`openthread` simulation build completed but `ot-rcp` is not at {}",
                    self.ot_rcp_sim_path().display()
                );
            }
        } else {
            info!("Using existing simulation ot-rcp build");
        }

        Ok(())
    }

    /// Setup the Chip environment
    ///
    /// In details:
    /// - Check system dependencies for building `chip-tool` (git, python3, pip3, etc.)
    /// - Clone the Chip repo if it doesn't exist, or updates it if it does
    /// - Activate the Chip environment
    fn setup_chip(
        &self,
        chip_dir: &Path,
        chip_gitref: Option<&str>,
        force_rebuild: bool,
    ) -> anyhow::Result<()> {
        warn!("Setting up Chip environment...");

        let chip_gitref = chip_gitref.unwrap_or(CHIP_DEFAULT_GITREF);

        // Check system dependencies
        self.check_tooling()?;

        // Remember where we were so we can tell, after checkout, whether the
        // checkout actually moved (and thus what needs rebuilding).
        let head_before = self.git_head(chip_dir);

        // Clone or update Chip repository
        let mut fetched = false;
        if !chip_dir.exists() {
            info!("Cloning Chip repository...");

            // Ensure parent directories exist
            if let Some(parent) = chip_dir.parent() {
                fs::create_dir_all(parent)
                    .context("Failed to create parent directories for Chip")?;
            }

            let mut cmd = Command::new("git");

            cmd.arg("clone")
                .arg("https://github.com/project-chip/connectedhomeip.git")
                .arg(chip_dir);

            if !self.print_cmd_output {
                cmd.arg("--quiet");
            }

            run_command(&mut cmd, self.print_cmd_output)?;
        } else {
            info!("Chip repository already exists");

            // Track the tip of the requested ref: fetch it so a *moving* branch
            // (e.g. `v1.5-branch`) is followed rather than pinned to whatever
            // commit was first cloned. Best-effort — an offline fetch failure
            // just leaves the existing checkout in place.
            //
            // A raw commit SHA (see `CHIP_DEFAULT_GITREF`) works here too:
            // GitHub serves reachable SHAs, so `FETCH_HEAD` becomes that commit
            // and the `reset --hard` below is a no-op re-pin rather than a
            // fast-forward. It also makes the fetch necessary rather than merely
            // an optimisation, since a shallow-ish or stale clone may not have
            // the object yet.
            let mut fetch = Command::new("git");
            fetch
                .current_dir(chip_dir)
                .arg("fetch")
                .arg("origin")
                .arg(chip_gitref);
            if !self.print_cmd_output {
                fetch.arg("--quiet");
            }
            fetched = run_command(&mut fetch, self.print_cmd_output).is_ok();
            if !fetched {
                warn!("git fetch origin {chip_gitref} failed; using the current checkout");
            }
        }

        // Undo our patches before checking out: they leave tracked files
        // modified, and `git checkout` aborts with "Your local changes would
        // be overwritten by checkout" as soon as `chip_gitref` moves to a ref
        // where those files differ - which is exactly what happens when the
        // pin is bumped past the upstream fix a patch waits for. The
        // `reset --hard` further down would clean the tree, but only *after*
        // the checkout has already failed.
        self.restore_chip_patch_paths(chip_dir);

        // Checkout the specified reference
        info!("Checking out Chip GIT reference: {chip_gitref}...");

        let mut cmd = Command::new("git");

        cmd.current_dir(chip_dir).arg("checkout").arg(chip_gitref);

        if !self.print_cmd_output {
            cmd.arg("--quiet");
        }

        // Add `--` to disambiguate checkout between branch and file
        cmd.arg("--");

        run_command(&mut cmd, self.print_cmd_output)?;

        // Fast-forward to the freshly fetched tip (branch tracking). Guarded on
        // `fetched` so a stale `FETCH_HEAD` from a previous run is never used.
        if fetched {
            let mut reset = Command::new("git");
            reset
                .current_dir(chip_dir)
                .arg("reset")
                .arg("--hard")
                .arg("FETCH_HEAD");
            if !self.print_cmd_output {
                reset.arg("--quiet");
            }
            run_command(&mut reset, self.print_cmd_output)?;
        }

        // Re-apply our local test patches: the `checkout` (and the `reset
        // --hard` above) restore a pristine tree, so this runs on every setup.
        self.apply_chip_patches(chip_dir)?;

        // Did HEAD actually move (tip advanced, or ref switched)? A fresh clone
        // (`head_before == None`) and `--force-rebuild` both count as "changed".
        let head_after = self.git_head(chip_dir);
        let checkout_changed = force_rebuild || head_before.is_none() || head_before != head_after;
        self.checkout_changed.set(checkout_changed);

        // When the checkout moved, drop stale `out/` so chip-tool and the
        // example apps are rebuilt against the new sources.
        if checkout_changed {
            let out_dir = chip_dir.join("out");
            if out_dir.exists() {
                info!("Checkout changed; cleaning previous build artifacts...");
                fs::remove_dir_all(&out_dir).context("Failed to remove existing out directory")?;
            }
        }

        // Detect host platform for selective submodule initialization
        let platform = self.host_platform()?;
        info!("Detected platform: {platform}");

        // Initialize submodules selectively for host platform only
        info!("Initializing submodules for platform: {platform}...");

        let mut cmd = Command::new("python3");

        cmd.current_dir(chip_dir)
            .arg("scripts/checkout_submodules.py")
            .arg("--shallow")
            .arg("--platform")
            .arg(platform);

        run_command_with(&mut cmd, self.print_cmd_output, !self.print_cmd_output)?;

        // Setup Python environment
        self.setup_py_env(chip_dir)?;

        info!("Chip environment setup completed successfully.");

        Ok(())
    }

    /// Apply the [`CHIP_PATCHES`] to the checked-out Chip tree.
    ///
    /// Idempotent: a patch that is already applied is detected (via a reverse
    /// `--check`) and skipped, so an offline setup - which leaves the previous
    /// tree in place instead of resetting it - does not fail.
    ///
    /// A patch that neither applies nor is already applied warns rather than
    /// failing the setup: the likeliest cause is that upstream changed (or
    /// fixed) the file, and in that case a broken setup is a worse outcome
    /// than running with the unpatched test.
    fn apply_chip_patches(&self, chip_dir: &Path) -> anyhow::Result<()> {
        for (name, diff) in CHIP_PATCHES {
            if self.git_apply(chip_dir, diff, &["--check"]).is_ok() {
                self.git_apply(chip_dir, diff, &[])
                    .with_context(|| format!("Failed to apply Chip patch `{name}`"))?;
                info!("Applied Chip patch `{name}`");
            } else if self
                .git_apply(chip_dir, diff, &["--reverse", "--check"])
                .is_ok()
            {
                debug!("Chip patch `{name}` already applied");
            } else {
                warn!(
                    "Chip patch `{name}` does not apply to this checkout and is not already \
                     applied; continuing without it (upstream may have changed or fixed it). \
                     See xtask/patches/chip/{name}.patch"
                );
            }
        }

        Ok(())
    }

    /// Restore every path touched by [`CHIP_PATCHES`] to its committed
    /// content, so the tree is pristine for a subsequent `git checkout`.
    ///
    /// Best-effort per path: a path that the current checkout does not have
    /// (the patch targets a file added later upstream) simply has nothing to
    /// restore.
    fn restore_chip_patch_paths(&self, chip_dir: &Path) {
        for path in Self::chip_patch_paths() {
            let mut cmd = Command::new("git");

            cmd.current_dir(chip_dir)
                .arg("checkout")
                .arg("--quiet")
                .arg("--")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());

            let _ = cmd.status();
        }
    }

    /// The repository-relative paths that [`CHIP_PATCHES`] modify, read off
    /// the `+++ b/<path>` headers of the diffs themselves so the list cannot
    /// drift away from the patches.
    fn chip_patch_paths() -> impl Iterator<Item = &'static str> {
        CHIP_PATCHES
            .iter()
            .flat_map(|(_, diff)| diff.lines().filter_map(|l| l.strip_prefix("+++ b/")))
    }

    /// Run `git apply` in `chip_dir`, feeding `diff` on stdin.
    fn git_apply(&self, chip_dir: &Path, diff: &str, args: &[&str]) -> anyhow::Result<()> {
        use std::io::Write;

        // `--check` runs are probes whose failure is an expected outcome
        // (see `apply_chip_patches`), so keep them quiet; a real apply that
        // fails is worth seeing.
        let stderr = if args.contains(&"--check") {
            Stdio::null()
        } else {
            Stdio::inherit()
        };

        let mut child = Command::new("git")
            .current_dir(chip_dir)
            .arg("apply")
            .args(args)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .context("Failed to spawn `git apply`")?;

        child
            .stdin
            .take()
            .context("`git apply` stdin unavailable")?
            .write_all(diff.as_bytes())
            .context("Failed to write patch to `git apply`")?;

        let status = child.wait().context("Failed to wait for `git apply`")?;

        anyhow::ensure!(status.success(), "`git apply` failed: {status}");

        Ok(())
    }

    fn check_tooling(&self) -> anyhow::Result<()> {
        for tool in REQUIRED_TOOLING {
            if which::which(tool).is_err() {
                anyhow::bail!("Required tool '{tool}' not found in $PATH");
            }
        }

        info!("System tools check passed");

        Ok(())
    }

    fn host_platform(&self) -> anyhow::Result<&str> {
        let os = env::consts::OS;
        let chip_platform = match os {
            "linux" => "linux",
            "macos" => "darwin",
            _ => anyhow::bail!("Unsupported host OS: {os}"),
        };

        Ok(chip_platform)
    }

    fn setup_py_env(&self, chip_dir: &Path) -> anyhow::Result<()> {
        info!("Setting up Python environment...");

        let venv_dir = chip_dir.join("venv");

        // Create virtual environment if it doesn't exist
        if !venv_dir.exists() {
            run_command(
                Command::new("python3")
                    .arg("-m")
                    .arg("venv")
                    .arg("venv")
                    .current_dir(chip_dir),
                self.print_cmd_output,
            )?;
        }

        // Install requirements
        let requirements_path = chip_dir.join("scripts/tests/requirements.txt");
        if requirements_path.exists() {
            let pip_path = venv_dir.join("bin/pip");

            run_command(
                Command::new(&pip_path)
                    .current_dir(chip_dir)
                    .arg("install")
                    .arg("--upgrade")
                    .arg("pip")
                    .arg("wheel"),
                self.print_cmd_output,
            )?;

            run_command(
                Command::new(&pip_path)
                    .env("PW_PROJECT_ROOT", chip_dir)
                    .current_dir(chip_dir)
                    .arg("install")
                    .arg("-r")
                    .arg("scripts/tests/requirements.txt"),
                self.print_cmd_output,
            )?;

            run_command(
                Command::new(&pip_path)
                    .env("PW_PROJECT_ROOT", chip_dir)
                    .current_dir(chip_dir)
                    .arg("install")
                    .arg("-r")
                    .arg("scripts/tests/requirements.txt"),
                self.print_cmd_output,
            )?;
        }

        let bootstrap_script = chip_dir.join("scripts/bootstrap.sh");
        let run_bootstrap = format!(
            r#"
            source "{}"
            "#,
            bootstrap_script.display(),
        );

        run_command_with(
            Command::new("bash")
                .current_dir(chip_dir)
                .arg("-c")
                .arg(&run_bootstrap),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        Ok(())
    }

    fn build_example(&self, example_dir: &str, output_dir: &str) -> anyhow::Result<()> {
        let chip_dir = self.chip_dir();

        // Source the activation script and build; both done by gn_build_example.sh
        let build_script = chip_dir.join("scripts/examples/gn_build_example.sh");

        let build_script = format!(
            r#"
            {} {} {}
            "#,
            build_script.display(),
            example_dir,
            output_dir,
        );

        // Skip activate.sh's `pw doctor` check, as for the Python wheel.
        run_command_with(
            Command::new("bash")
                .current_dir(chip_dir)
                .env("PW_ACTIVATE_SKIP_CHECKS", "1")
                .arg("-c")
                .arg(&build_script),
            self.print_cmd_output,
            !self.print_cmd_output,
        )?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ChipBuilder, CHIP_PATCHES};

    /// Every patch must yield at least one path.
    ///
    /// The paths are parsed off the `+++ b/<path>` headers, so a patch
    /// regenerated without the `b/` prefix (e.g. `git diff --no-prefix`) would
    /// silently yield none - turning `restore_chip_patch_paths` into a no-op
    /// and re-introducing the "local changes would be overwritten by checkout"
    /// failure the next time `CHIP_DEFAULT_GITREF` moves.
    #[test]
    fn every_chip_patch_declares_paths() {
        for (name, diff) in CHIP_PATCHES {
            let paths: Vec<_> = diff
                .lines()
                .filter_map(|l| l.strip_prefix("+++ b/"))
                .collect();

            assert!(
                !paths.is_empty(),
                "patch `{name}` yields no `+++ b/<path>` headers; \
                 `restore_chip_patch_paths` would not clean it up"
            );

            for path in paths {
                assert!(
                    !path.is_empty() && !path.starts_with('/'),
                    "patch `{name}` has a suspicious path: {path:?}"
                );
            }
        }

        // The parser used in production must agree with the above.
        assert!(ChipBuilder::chip_patch_paths().count() >= CHIP_PATCHES.len());
    }
}
