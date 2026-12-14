# KernelGuard

**eBPF-Powered Runtime Security Sandbox**

KernelGuard is a Linux-focused runtime security project intended to monitor and apply selected restrictions to untrusted Python workloads. It combines Python orchestration, C/eBPF programs, Linux process facilities, and explicit security policies.

> **Current status:** Repository and environment preparation are complete. Application implementation has not started. This document distinguishes verified environment tests from planned project features.

## Table of contents

- [Overview](#overview)
- [Problem statement](#problem-statement)
- [Goals and scope](#goals-and-scope)
- [Architecture](#architecture)
- [Monitoring and enforcement](#monitoring-and-enforcement)
- [Environment setup](#environment-setup)
- [Verified environment results](#verified-environment-results)
- [Known platform constraints](#known-platform-constraints)
- [Planned repository layout](#planned-repository-layout)
- [Development workflow](#development-workflow)
- [Implementation roadmap](#implementation-roadmap)
- [Testing strategy](#testing-strategy)
- [Security principles](#security-principles)
- [Troubleshooting](#troubleshooting)
- [Current status](#current-status)

## Overview

KernelGuard aims to provide a controlled execution workflow for Python scripts that should not be trusted by default. The system is planned to observe selected kernel events, associate activity with a target workload, evaluate configured policy, and apply restrictions only through mechanisms supported by the running Linux kernel.

Planned technology areas:

- Python for orchestration, policy handling, process lifecycle, and the CLI.
- C and eBPF for kernel-side event observation and supported enforcement hooks.
- libbpf and CO-RE for loading eBPF objects where suitable kernel BTF is available.
- Linux process and cgroup facilities for workload scoping.
- JSON for readable security policy configuration.
- pytest and platform integration tests for validation.

The design separates observing an operation from preventing an operation. This distinction is fundamental to the security model.

## Problem statement

Executing an unknown Python script directly on a workstation can expose local files, network resources, and other processes to unintended activity. A useful runtime sandbox needs more than a log of system calls: it needs a workload boundary, explicit policy, reliable event attribution, and enforcement mechanisms whose behaviour is understood.

KernelGuard is intended to address selected risks by building a Linux-based runtime monitor and restriction layer for:

1. Process execution attempts.
2. Outbound network connection attempts.
3. Filesystem write-related activity.
4. Policy decisions and security alerts.
5. Workload startup, monitoring, and cleanup.

The initial scope is narrower than a general-purpose virtual machine or container runtime. Security guarantees will be documented according to the hooks and isolation facilities actually implemented and tested.

## Goals and scope

### Goals

- Provide a CLI workflow for launching a Python workload under KernelGuard.
- Monitor selected process, network, and filesystem-related events.
- Associate events with the intended workload.
- Load and validate a JSON policy before launching a workload.
- Support network and filesystem restrictions where suitable enforcement mechanisms are available.
- Keep the controller, eBPF programs, and policy engine modular.
- Report unsupported kernel capabilities instead of silently weakening security.
- Clean up child processes, cgroup state, BPF links, and other resources.
- Document installation, usage, compatibility, and reproducible tests.

### In scope

- Linux runtime monitoring for selected event classes.
- Python process orchestration and a command-line interface.
- Policy parsing, validation, and decision logic.
- eBPF programs built for capabilities available on the target kernel.
- Workload scoping and lifecycle management.
- Explicit enforcement integrations with allowed/denied behaviour tests.
- Structured logs and actionable alerts.

### Non-goals for the initial version

- Replacing a virtual machine or hardened container runtime.
- Claiming that every Linux syscall or kernel operation is monitored.
- Claiming universal filesystem protection from a single write tracepoint.
- Claiming tracepoints or ordinary kprobes can deny syscalls simply by returning an error from a BPF program.
- Guaranteeing protection against kernel vulnerabilities, malicious kernel modules, or a compromised host.
- Claiming production certification or complete malware/ransomware prevention.

## Architecture

The components below describe the intended design. They are not a claim that these modules already exist.

### 1. Command-line interface

The CLI will accept a target Python script, optional arguments, and a policy selection. It will validate inputs, report capability checks, and coordinate the workload lifecycle.

Illustrative future command:

```bash
kernelguard run examples/untrusted.py --policy policies/restricted.json
```

This command is a proposal only; it is not implemented yet.

### 2. Python controller

The controller is expected to:

- Check required kernel and userspace capabilities.
- Parse and validate policy configuration.
- Create and supervise the target process.
- Establish workload scope before untrusted code begins.
- Load and attach required BPF programs.
- Receive and decode kernel events.
- Apply policy through selected enforcement integrations.
- Handle signals, failures, and cleanup.

### 3. eBPF monitoring layer

The eBPF layer is planned to observe selected kernel events, including process execution, TCP connection activity, and filesystem write-related activity.

The attachment type will be selected per event and kernel capability. Tracepoints and kprobes are useful observation mechanisms, but their presence alone does not provide a general syscall-denial mechanism.

### 4. Policy engine

The policy engine will validate policy structure and evaluate normalized event data against configured rules. It should be testable without loading eBPF programs.

Potential policy fields include:

- A default decision.
- Network allowlists or denylists.
- Filesystem path rules.
- Monitoring and alert preferences.
- Explicit behaviour for unavailable enforcement features.

The final schema will be documented with its validator and examples when implemented.

### 5. Workload isolation and lifecycle

The project will investigate cgroups and other Linux process-scoping facilities. The controller must not assume that a cgroup hierarchy is writable merely because a cgroup filesystem is mounted.

The target process should enter its intended scope before untrusted code executes. Cleanup must be safe on normal exit, error exit, and interruption.

### 6. Event reporting

Events should use a consistent representation containing, where available:

- Event type.
- Process and thread identifiers.
- Process command name.
- Relevant resource information.
- Timestamp or monotonic time.
- Policy decision and reason, when applicable.

The reporting layer must distinguish observed activity, a policy decision, and an operation actually denied by the kernel.

## Monitoring and enforcement

KernelGuard will maintain separate paths for visibility and control.

| Concern | Intended approach | Qualification |
|---|---|---|
| Process execution visibility | eBPF tracepoint or another supported hook | Observation does not itself deny execution |
| Network visibility | eBPF network or syscall-related hook | Coverage depends on the selected hook |
| Network restriction | Supported cgroup or other kernel enforcement attachment | Must be tested on the target hierarchy |
| Filesystem write visibility | Suitable tracepoint, kprobe, or other observation source | A write event is not universal filesystem mediation |
| Filesystem restriction | BPF LSM or another explicitly selected Linux facility | Availability must be checked at runtime |
| Workload association | Process identity plus an available isolation boundary | PID filtering alone is not complete isolation |

A policy decision is not proof of enforcement. KernelGuard will report an operation as blocked only when a tested enforcement mechanism has actually rejected it.

## Environment setup

The initial development environment is Ubuntu 24.04.5 LTS running under WSL2 on Windows. The observed WSL kernel during preparation was:

```text
5.15.167.4-microsoft-standard-WSL2
```

The following userspace tools and libraries were installed:

- GCC and the standard build toolchain.
- Clang and LLVM with a BPF compilation target.
- libbpf development headers and library.
- libelf development headers and library.
- pkg-config.
- Python development headers, venv, and pip.
- BCC tools and Python bindings.
- bpftool (a versioned Ubuntu package binary was used for inspection).

Reference installation command for a similar Ubuntu environment:

```bash
sudo apt update
sudo apt install -y \
    build-essential clang llvm \
    linux-tools-common \
    libbpf-dev libelf-dev pkg-config \
    python3-dev python3-venv python3-pip \
    bpfcc-tools python3-bpfcc
```

Package availability and versions differ between Ubuntu releases and kernel builds. This is a setup reference, not a guarantee that every package is required on every host.

## Verified environment results

The following checks were actually performed during the initial environment-preparation session.

### Toolchain and BTF

- Ubuntu 24.04.5 LTS was installed in WSL2.
- Clang exposed BPF, bpfeb, and bpfel compilation targets.
- The running kernel exposed `/sys/kernel/btf/vmlinux`.
- A CO-RE header was generated from the running kernel BTF data.
- libbpf headers and libraries were available to the C compiler.

### CO-RE compilation

A minimal tracepoint program was compiled into an eBPF ELF object. The object was identified as a 64-bit little-endian relocatable eBPF ELF file with debug information.

The temporary program used `syscalls:sys_enter_execve` and did not modify or deny the observed operation.

### Kernel loading and attachment

A small libbpf loader was compiled and executed with elevated privileges. The observed test sequence completed successfully:

1. The loader opened the eBPF object.
2. The kernel accepted the program.
3. The program attached to `syscalls:sys_enter_execve`.
4. A harmless `/usr/bin/true` process was executed while the attachment was active.
5. The BPF link was detached.
6. The object was closed and resources were cleaned up.
7. The loader exited with status zero.

This verifies basic eBPF object loading and tracepoint attachment in the tested WSL environment. The program was intentionally a no-op. This test did **not** verify event transport, event decoding, policy decisions, process isolation, or active blocking.

### Repository and branch preparation

- GitHub repository: `Shravan397/KernelGuard`.
- Development branch: `shravan-work`.
- Stable/default branch: `main`.
- Active development is intended to take place on `shravan-work`.
- Changes intended for the stable branch should follow the agreed pull-request workflow.

## Known platform constraints

The current WSL2 kernel has limitations that affect the design. These findings apply to the inspected environment and must be rechecked on other target machines.

### BPF LSM is unavailable

The inspected kernel configuration reported:

```text
# CONFIG_BPF_LSM is not set
```

The BPF LSM program type was also reported unavailable by the feature probe. Therefore, BPF LSM-based filesystem enforcement cannot be assumed to work in this environment.

### cgroup v2 is present but not validated for this project

A cgroup v2 filesystem was observed at:

```text
/sys/fs/cgroup/unified
```

However, its `cgroup.controllers` file was empty, and the normal user could not write to the hierarchy root during the initial inspection. Root-level creation of a temporary cgroup and attachment of a cgroup BPF program have not yet been verified.

A mounted cgroup v2 filesystem is not proof that the required controllers or BPF attachment operations are usable.

### BCC compilation encountered a header limitation

A minimal BCC compilation attempt could not find matching kernel headers or the kernel headers helper module for the running WSL kernel. This is why CO-RE with libbpf was explored and successfully used for the basic tracepoint test.

This does not mean BCC is universally unusable; it means the tested BCC compilation path was not ready in this WSL environment.

### Privileges

The feature probe indicated that the BPF syscall is restricted to privileged users in this environment. The successful loader test was run with `sudo`.

A privileged loader increases the impact of mistakes. KernelGuard must validate inputs, minimize privileged operations, and keep untrusted Python code out of the controller's privilege context.

## Planned repository layout

The following is a target structure. Directories and files will be added as responsibilities are implemented and tested.

```text
KernelGuard/
├── README.md
├── pyproject.toml
├── policies/
│   └── examples/
├── src/
│   └── kernelguard/
│       ├── __init__.py
│       ├── cli/
│       ├── controller/
│       ├── policy/
│       ├── runtime/
│       ├── events/
│       └── enforcement/
├── ebpf/
│   ├── include/
│   ├── process/
│   ├── network/
│   └── filesystem/
├── tests/
│   ├── unit/
│   ├── integration/
│   └── platform/
├── scripts/
└── docs/
```

This is a proposed organization, not a claim that these modules currently exist.

## Development workflow

### Branch rules

- Use `shravan-work` for active development.
- Keep `main` as the stable branch.
- Do not develop directly on `main`.
- Inspect the working tree and current branch before making changes.
- Keep commits focused and use descriptive commit messages.
- Review the diff before committing.
- Do not force-push or rewrite shared branch history during routine work.

### Local checkout

Example commands for a fresh checkout:

```bash
git clone --branch shravan-work \
    https://github.com/Shravan397/KernelGuard.git
cd KernelGuard
git status --short --branch
```

### Change verification

Before a change is committed:

1. Review the complete diff.
2. Run relevant formatting and static checks.
3. Run relevant unit tests.
4. Run platform integration tests only when the required kernel capability is present.
5. Record skipped tests and the reason they were skipped.
6. Confirm documentation matches implemented behaviour.

## Implementation roadmap

The following phases are a development plan. None should be considered complete merely because the environment can compile and attach a no-op BPF program.

### Phase 1 — Project foundation

- Establish Python package metadata and supported Python versions.
- Define CLI entry points and configuration locations.
- Design a versioned JSON policy schema.
- Add policy parsing and validation tests.
- Define shared event and result models.
- Establish linting, formatting, and test configuration.

### Phase 2 — Monitoring foundation

- Implement the BPF object build workflow.
- Add a libbpf-based loading and attachment layer.
- Implement process execution event capture.
- Add a reliable event transport mechanism.
- Decode events in Python and test event attribution.
- Handle attachment failures and cleanup.

### Phase 3 — Network and filesystem visibility

- Add a network event source with documented coverage.
- Add filesystem write-related monitoring.
- Normalize kernel events into shared Python models.
- Test event filtering and target workload association.
- Measure overhead using a reproducible workload.

### Phase 4 — Workload scoping

- Inspect the available cgroup hierarchy at runtime.
- Verify cgroup creation and process placement.
- Verify the required BPF attachment type independently.
- Implement safe process lifecycle and cleanup.
- Provide a clear fallback or refuse secure mode when required isolation is unavailable.

### Phase 5 — Policy enforcement

- Select enforcement mechanisms supported by the target kernel.
- Implement network restrictions and test allowed and denied cases.
- Select and implement a supported filesystem restriction mechanism.
- Ensure unsupported enforcement requests fail clearly.
- Verify that observed denials correspond to actual kernel enforcement.

### Phase 6 — Integration and hardening

- Connect CLI, controller, event pipeline, policy engine, and enforcement.
- Test normal exit, errors, signals, and cleanup.
- Test malformed policies and invalid target paths.
- Review privilege boundaries and input handling.
- Document kernel and distribution compatibility.

### Phase 7 — Delivery

- Complete installation and usage documentation.
- Add reproducible test and demonstration instructions.
- Record performance methodology and measured results.
- Perform a final repository and security review.
- Publish only claims supported by tests and platform evidence.

## Testing strategy

Testing will be layered so portable logic can be validated independently from kernel-specific integration.

### Unit tests

Planned unit coverage includes:

- Policy schema validation.
- Allowlist and denylist matching.
- Path normalization and policy edge cases.
- Event decoding and normalization.
- CLI argument validation.
- Error reporting and cleanup decisions.

### Integration tests

Where the host kernel supports the required feature, integration tests will cover:

- BPF object opening and loading.
- Program attachment and detachment.
- Event generation and delivery.
- Workload filtering.
- Policy-to-enforcement integration.
- Allowed and denied network operations.
- Filesystem restrictions using the selected enforcement mechanism.

### Platform tests

Kernel-dependent tests must report why they are skipped when a feature is absent. A passing Python unit-test suite must not be presented as proof that kernel enforcement works.

### Performance tests

The project intends to measure monitoring overhead against a baseline. Any latency target, including a sub-millisecond target, must be supported by repeatable measurements stating the workload, kernel, hardware, sample count, and calculation method.

## Security principles

1. **Observation is not enforcement.** A tracepoint event does not automatically prevent the operation.
2. **A PID filter is not a complete sandbox.** Workload identity and lifecycle must be handled carefully.
3. **Capability detection is mandatory.** Check program types, attach points, privileges, BTF, and cgroup availability before enabling a feature.
4. **Fail closed for requested security controls.** If a requested restriction cannot be installed, do not silently run as though it were active.
5. **Keep untrusted code unprivileged.** The controller should perform only the privileged setup it needs and should not execute the target script with controller privileges.
6. **Clean up reliably.** BPF links, maps, cgroups, and child processes must be handled on all exit paths.
7. **Be precise in reporting.** Distinguish detected, evaluated, allowed, denied, and unsupported states.
8. **Document coverage.** Every monitoring or enforcement feature must state what it covers and what it does not cover.
9. **Test real behaviour.** A successful compile is not a runtime test; a successful attach is not an enforcement test.
10. **Avoid unsupported guarantees.** KernelGuard is not a replacement for a security boundary such as a properly configured VM.

## Troubleshooting

### Clang cannot find a BPF target

Check the installed target list:

```bash
clang --print-targets | grep -i bpf
```

The compiler must expose a BPF target before attempting to compile eBPF objects.

### Kernel BTF is unavailable

Check:

```bash
test -r /sys/kernel/btf/vmlinux && echo "BTF available"
```

CO-RE workflows generally require suitable BTF information from the running kernel. Do not assume every Linux kernel or WSL build provides it.

### BPF loading returns permission errors

Check effective privileges and kernel feature availability. Elevated privileges are not a substitute for a missing kernel program type or disabled kernel configuration option.

### BCC cannot find kernel headers

BCC commonly needs headers matching the running kernel. In the tested WSL setup, the expected headers path and kheaders module were unavailable. The tested CO-RE/libbpf route avoided that particular build dependency for the minimal tracepoint program.

### cgroup v2 has no controllers

Inspect the actual mount and controller files. An empty controller list means expected resource controllers are not exposed through that hierarchy; it does not by itself establish whether every cgroup BPF attachment is impossible. Test the exact operation required by the feature.

## Current status

| Area | Status |
|---|---|
| GitHub repository created and connected | Complete |
| `shravan-work` development branch | Confirmed |
| Ubuntu 24.04 on WSL2 | Installed |
| Clang/LLVM BPF target | Verified |
| Kernel BTF and CO-RE header | Verified |
| Minimal CO-RE eBPF compilation | Passed |
| libbpf loader compilation | Passed |
| eBPF kernel loading | Passed |
| execve tracepoint attachment | Passed |
| Harmless process execution during attachment | Passed |
| Clean detach and loader exit | Passed |
| Event collection and decoding | Not implemented |
| cgroup creation and BPF attachment | Not yet verified |
| Network enforcement | Not implemented |
| Filesystem enforcement | Not implemented |
| Python controller and CLI | Not implemented |
| Automated project test suite | Not implemented |

## Development principle

KernelGuard will be built incrementally, with each component integrated and tested against the real environment. Documentation and status tables will be updated as evidence changes. The project will prefer an explicitly documented platform limitation over a feature that only appears to work in a demonstration.
