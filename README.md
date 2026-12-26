# KernelGuard

**eBPF-Powered Runtime Security Sandbox**

KernelGuard is a Linux-focused runtime security project that monitors selected kernel events and evaluates them against configurable security policies. It combines Python orchestration, C/eBPF monitoring programs, structured security events, and a policy evaluation engine.

> **Current status:** Process execution monitoring, event decoding, process policy evaluation, and CLI runtime integration are implemented. Network monitoring is under development. Kernel-level security enforcement, filesystem monitoring, and complete workload isolation are not yet implemented.

## Table of Contents

- Overview
- Features and Current Implementation
- Architecture
- Installation and Environment
- CLI Usage
- Policy Configuration
- Process Monitoring
- Policy Evaluation
- Security Model and Limitations
- Testing
- Repository Structure
- Development Workflow
- Roadmap

## Overview

Running an untrusted Python script directly on a workstation can expose local files, network resources, and other processes to unintended activity.

KernelGuard aims to provide a foundation for monitoring such workloads, evaluating their behaviour against explicit policies, and eventually applying supported kernel-level restrictions.

The project distinguishes three separate operations:

1. **Observation:** Detecting activity through kernel events.
2. **Policy evaluation:** Determining whether an observed event matches configured rules.
3. **Enforcement:** Actually preventing an operation through a supported kernel mechanism.

These operations must never be treated as equivalent.

## Features and Current Implementation

| Component | Current status |
|---|---|
| Python package foundation | Implemented |
| Policy models and validation | Implemented |
| Security event models | Implemented |
| JSON event serialization | Implemented |
| Linux kernel capability diagnostics | Implemented |
| BCC-based process execution monitor | Implemented |
| Real execve event capture | Verified |
| Process policy evaluation | Implemented |
| Process monitoring runtime | Implemented |
| CLI status and doctor commands | Implemented |
| CLI process monitoring command | Implemented |
| Network connection monitoring | Under development |
| Filesystem event monitoring | Not implemented |
| Kernel-level network blocking | Not implemented |
| Kernel-level filesystem blocking | Not implemented |
| Complete workload isolation | Not implemented |
| Full sandbox launcher and lifecycle | Not implemented |

## Architecture

KernelGuard is organized into separate components.

### 1. CLI

The command-line interface provides:

- Project status information.
- Linux kernel capability diagnostics.
- Process monitoring using a supplied policy.
- Structured event and policy-decision output.

### 2. Python policy engine

The policy engine validates policy configuration and evaluates supported security events.

Current process policy behaviour:

- Matches the requested executable path against configured process rules.
- Uses the first matching rule in declaration order.
- Uses the configured default action when no rule matches.
- Produces a structured policy decision with a reason.

Network and filesystem event policy evaluation are not yet implemented.

### 3. eBPF monitoring layer

The process monitor uses BCC to load and attach a C/eBPF program to:

`syscalls:sys_enter_execve`

The program observes process execution attempts and transfers event information to Python through a perf event buffer.

The Python monitor decodes these events into KernelGuard security event objects.

### 4. Runtime integration

The process runtime connects:

- The process execution monitor.
- Event decoding.
- The policy evaluation engine.
- Structured event and decision reporting.

The runtime currently supports process execution events.

### 5. Future enforcement layer

Future work will investigate appropriate Linux enforcement mechanisms, including supported cgroup BPF attachments and BPF LSM where available.

A monitoring tracepoint alone cannot provide general syscall-denial behaviour.

## Installation and Environment

### Development environment

The verified development environment includes:

- Windows with WSL2.
- Ubuntu 24.04.5 LTS.
- WSL kernel `5.15.167.4-microsoft-standard-WSL2`.
- Python 3.12.3 in the WSL development environment.
- BCC and its Python bindings.
- pytest.
- Ruff.

BCC requires kernel build headers compatible with the running kernel. The tested WSL environment required preparation of matching kernel headers before BCC compilation and attachment succeeded.

### Activate the WSL development environment

From Ubuntu WSL:

```bash
cd "/mnt/c/D Drive/KernelGuard"
source ~/.venvs/kernelguard-bcc/bin/activate
```

Check the available commands:

```bash
python --version
pytest --version
ruff --version
```

### Install the project

From the repository root:

```bash
python -m pip install -e .
```

For development dependencies:

```bash
python -m pip install -e ".[dev]"
```

The exact optional dependency group should match the current `pyproject.toml`.

## CLI Usage

KernelGuard exposes the following CLI commands.

### Check project status

```bash
kernelguard status
```

Displays the current implementation and platform status.

### Inspect Linux capabilities

```bash
kernelguard doctor
```

Checks relevant Linux kernel capabilities and reports available, unavailable, or unknown features.

### Start process monitoring

```bash
sudo "$(which kernelguard)" monitor \
  --policy "/mnt/c/D Drive/KernelGuard/examples/policy.json"
```

The monitoring command requires suitable Linux privileges and BCC/kernel support.

The optional polling timeout can be specified using:

```bash
--poll-timeout-ms 100
```

Use the policy file present in the repository and adjust the path if your checkout differs.

## Policy Configuration

KernelGuard uses structured policy models.

The policy model currently includes:

- Policy name and version.
- Default action.
- Process rules.
- Network rules.
- Filesystem rules.

Supported policy actions:

- `allow`
- `deny`
- `alert`
- `audit`

The current policy evaluation engine implements process execution rules only.

Network and filesystem policy models are foundations for future implementation; their presence does not mean those operations are currently controlled.

## Process Monitoring

The process monitor observes execution attempts using the Linux execve syscall entry tracepoint.

The event pipeline is:

1. The kernel receives an execve syscall attempt.
2. The eBPF program collects event information.
3. The event is transferred through a perf buffer.
4. Python receives and decodes the event.
5. KernelGuard creates a structured process event.
6. The policy engine evaluates the event.
7. The CLI reports the event and decision.

### Important event attribution detail

At `sys_enter_execve`, the process command name may still represent the calling process rather than the executable being requested.

For that reason, KernelGuard distinguishes the process command name from the requested executable target.

An execve entry event represents an execution attempt. It does not prove that the requested executable successfully started.

## Policy Evaluation

The current process policy engine uses exact executable-path matching.

Rules are evaluated in their declared order.

When a matching rule is found, its configured action is returned. If no rule matches, the policy's default action is used.

A policy decision is a logical result produced by the Python engine. It does not automatically change the result of the underlying kernel operation.

## Security Model and Limitations

KernelGuard is an evolving security research and engineering project. It is not currently a complete production sandbox.

### Observation is not enforcement

The process monitor observes syscall entry events. It does not block execution.

The current CLI explicitly reports:

`"enforcement": "not_applied"`

### Network monitoring

Network connection monitoring is being developed separately. Its event coverage and protocol classification must be verified before it is considered complete.

### Filesystem monitoring

Filesystem write monitoring has not yet been implemented.

### Workload isolation

A complete workload launcher, cgroup lifecycle, and process isolation boundary are not yet implemented.

### Kernel compatibility

Available eBPF program types, attachment mechanisms, BTF, cgroup controllers, and privileges vary between Linux environments.

KernelGuard must report unavailable capabilities rather than silently treating unsupported security controls as active.

### Privilege separation

The monitoring controller may require elevated privileges. Untrusted workloads must not inherit controller privileges.

## Testing

Run the Python test suite:

```bash
python -m pytest -q
```

Run Ruff:

```bash
ruff check .
```

Check patch whitespace:

```bash
git diff --check
```

Kernel-dependent integration tests must be run on an environment that supports the required BPF functionality.

A passing unit-test suite does not prove that kernel-level enforcement works.

### Recorded verification

The last recorded full test run following process runtime and CLI integration reported:

- 196 tests passed.
- 1 test skipped.
- Ruff checks passed.
- Git diff whitespace checks passed.
- Real process execution events were captured through the WSL kernel using BCC.

These are recorded results, not a claim that every future checkout or environment will produce identical results.

## Repository Structure

```text
KernelGuard/
├── README.md
├── pyproject.toml
├── examples/
│   └── policy.json
├── ebpf/
│   └── process/
│       └── exec_monitor.c
├── src/
│   └── kernelguard/
│       ├── cli.py
│       ├── diagnostics.py
│       ├── events/
│       │   ├── models.py
│       │   └── serializer.py
│       ├── monitoring/
│       │   └── process.py
│       ├── policy/
│       │   ├── models.py
│       │   ├── validator.py
│       │   └── engine.py
│       └── runtime/
│           └── monitor.py
├── tests/
└── docs/
    ├── ARCHITECTURE.md
    └── PROJECT_STATUS.md
```

This layout highlights the main implemented components. Additional files and tests exist in the repository.

## Development Workflow

### Branches

- `main` is the stable branch.
- `shravan-work` is the active development branch.
- Feature work should be committed to the development branch.
- Changes should be reviewed before integration into `main`.

### Before committing

```bash
git status --short --branch
git diff --check
python -m pytest -q
ruff check .
git diff
```

Use focused commits with descriptive messages.

Avoid rewriting shared branch history or force-pushing.

## Roadmap

### Phase 1 — Foundation

- [x] Python package foundation.
- [x] Policy models and validation.
- [x] Security event models.
- [x] JSON serialization.
- [x] Linux capability diagnostics.

### Phase 2 — Process monitoring

- [x] BCC process execution monitor.
- [x] eBPF execve tracepoint attachment.
- [x] Python event decoding.
- [x] Process policy evaluation.
- [x] Runtime integration.
- [x] CLI monitoring workflow.
- [x] Real kernel event verification.

### Phase 3 — Network monitoring

- [ ] Complete network monitor review.
- [ ] Verify IPv4 and IPv6 event handling.
- [ ] Verify protocol classification.
- [ ] Test real kernel event delivery.
- [ ] Integrate verified events into the runtime.

### Phase 4 — Filesystem monitoring

- [ ] Select appropriate monitoring hooks.
- [ ] Implement filesystem event capture.
- [ ] Normalize filesystem events.
- [ ] Verify event attribution.

### Phase 5 — Enforcement and isolation

- [ ] Identify supported kernel enforcement mechanisms.
- [ ] Implement and test network restrictions.
- [ ] Investigate filesystem enforcement.
- [ ] Implement workload scoping.
- [ ] Build safe process lifecycle and cleanup.
- [ ] Verify actual allowed and denied operations.

### Phase 6 — Integration and delivery

- [ ] Integrate all verified components.
- [ ] Add end-to-end tests.
- [ ] Measure monitoring overhead.
- [ ] Complete installation and usage documentation.
- [ ] Perform final security and repository audits.

## Security Principles

1. Observation must never be confused with enforcement.
2. Policy decisions must be explicit and auditable.
3. Unsupported kernel features must be reported.
4. Untrusted workloads must not execute with controller privileges.
5. Resource cleanup must be handled on success, failure, and interruption.
6. Monitoring coverage and limitations must be documented.
7. Security claims must be supported by reproducible tests.
8. A demonstration must never be presented as proof of complete isolation.

---

**KernelGuard — Building a verifiable Linux runtime security monitor, one tested component at a time.**