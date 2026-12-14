
# KernelGuard
## eBPF-Powered Runtime Security Sandbox

**Organization:** Infotact Solutions  
**Domain:** Systems Programming & Cybersecurity  
**Primary Languages:** Python and C  
**Kernel Technology:** eBPF  
**Repository:** Shravan397/KernelGuard  
**Integration Branch:** main  
**Development Branch:** shravan-work  
**Project Status:** Initial Setup

---

## 1. Project Overview

KernelGuard is a Linux-based runtime security sandbox.

It is designed to monitor and control potentially dangerous
Python programs using Linux kernel-level security mechanisms.

The project uses eBPF programs to observe selected operating
system activities and enforce supported security policies.

A Python controller manages the monitoring infrastructure
and provides an interface for users.

## 2. Problem Statement

Untrusted Python scripts can execute with the permissions
of the user who launches them.

Malicious scripts may attempt to:

- Establish unauthorized network connections.
- Execute unexpected external programs.
- Modify important filesystem locations.
- Write potentially harmful data.
- Perform suspicious system operations.

KernelGuard aims to provide additional runtime protection
through kernel-assisted monitoring and enforcement.

## 3. Project Objectives

- Develop eBPF programs using C.
- Integrate eBPF with Python using BCC.
- Monitor process execution events.
- Monitor network connection attempts.
- Audit filesystem write operations.
- Implement process-specific monitoring.
- Integrate Linux cgroups.
- Develop a JSON-based policy engine.
- Block supported unauthorized operations.
- Build a security-focused CLI.
- Provide useful security alerts.
- Implement reliable resource cleanup.
- Measure performance overhead.

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Controller and CLI |
| C | eBPF programs |
| eBPF | Kernel-level monitoring |
| BCC | Python/eBPF integration |
| Linux | Target operating system |
| cgroups v2 | Process isolation |
| JSON | Security policies |
| argparse | CLI arguments |
| pytest | Automated testing |
| Git | Version control |
| GitHub | Source code hosting |

## 5. System Architecture

The planned architecture consists of:

1. Security CLI.
2. Python BCC Controller.
3. Process Manager.
4. cgroups Manager.
5. eBPF Process Monitor.
6. eBPF Network Monitor.
7. eBPF Filesystem Monitor.
8. JSON Policy Engine.
9. Event Processor.
10. Security Alert Manager.
11. Logging and Audit System.
12. Resource Cleanup Manager.

## 6. Core Modules

### 6.1 eBPF Engine

Contains kernel-level C programs responsible for
monitoring selected operating system operations.

### 6.2 Python Controller

Loads and manages eBPF programs through BCC.

It receives kernel events and coordinates policy evaluation.

### 6.3 Process Management

Identifies the target process and manages its lifecycle.

### 6.4 cgroups Integration

Provides process-group-based monitoring and isolation.

### 6.5 Policy Engine

Loads JSON security policies and evaluates
whether requested operations are authorized.

### 6.6 Security CLI

Provides commands to launch and monitor untrusted scripts.

### 6.7 Alert Manager

Reports detected and blocked security events.

## 7. Planned CLI

Example commands:

```bash
kernelguard run untrusted.py --block-network
kernelguard run untrusted.py --policy policies/default.json
kernelguard status
kernelguard policy validate policies/default.json
```

These commands describe the intended interface.
They are not yet implemented.

## 8. Security Policies

Policies will use JSON configuration files.

Planned controls include:

- Network allowlists.
- Authorized IP addresses.
- Filesystem permissions.
- Protected filesystem paths.
- Process execution restrictions.
- Default-deny behavior.

## 9. Development Roadmap

### Week 1: eBPF Foundations

- Study eBPF architecture.
- Prepare the Linux environment.
- Develop process execution monitoring.
- Integrate BCC with Python.
- Validate actual kernel events.

### Week 2: System Monitoring

- Develop network monitoring.
- Develop filesystem monitoring.
- Implement process filtering.
- Integrate cgroups.
- Perform filesystem interception audits.
- Measure monitoring overhead.

### Week 3: Active Enforcement

- Implement supported security hooks.
- Develop the JSON policy engine.
- Implement network authorization.
- Implement filesystem authorization.
- Test unauthorized operation blocking.

### Week 4: Packaging and Finalization

- Finalize the CLI.
- Improve security alerts.
- Implement resource cleanup.
- Prepare systemd integration.
- Complete automated tests.
- Prepare the final demonstration.

## 10. Testing Strategy

Testing will include:

- Python unit tests.
- Policy validation tests.
- eBPF compilation tests.
- Kernel program loading tests.
- Process monitoring tests.
- Network monitoring tests.
- Filesystem auditing tests.
- Enforcement tests.
- Integration tests.
- Performance benchmarks.
- Cleanup tests.

Kernel-dependent tests will run in a supported Linux
environment.

## 11. Performance Requirements

The project targets low monitoring overhead.

The mid-project target is less than 1 ms additional
latency per monitored operation.

Performance will be measured through repeatable
benchmarks and documented with actual results.

## 12. Planned Repository Structure

```text
KernelGuard/
├── src/
│   └── kernelguard/
│       ├── cli.py
│       ├── controller.py
│       ├── process.py
│       ├── cgroups.py
│       ├── policy.py
│       ├── events.py
│       ├── alerts.py
│       └── ebpf/
├── policies/
├── tests/
├── scripts/
├── systemd/
├── docs/
├── README.md
├── pyproject.toml
└── .gitignore
```

## 13. Development Guidelines

- Inspect existing implementation before modifying it.
- Use meaningful commits.
- Maintain organized Git branches.
- Review changes before integration.
- Test new functionality.
- Document architectural decisions.
- Avoid unnecessary dependencies.
- Preserve existing work.
- Verify features before declaring completion.

## 14. Security Considerations

KernelGuard requires appropriate Linux privileges
to load and manage kernel programs.

Kernel capabilities and supported hooks must be
validated before initialization.

Monitoring and enforcement are separate capabilities.

Only supported enforcement mechanisms will be used
to deny unauthorized operations.

Security limitations will be documented explicitly.

## 15. Development Status

| Component | Current Status |
|---|---|
| Local project folder | Initialized |
| Git repository | Initialized |
| GitHub repository | Created |
| GitHub remote | Connected |
| README | Initial documentation |
| Linux environment | Pending |
| eBPF programs | Not started |
| Python controller | Not started |
| cgroups integration | Not started |
| Policy engine | Not started |
| Security CLI | Not started |
| Automated tests | Not started |

## 16. Final Deliverables

The intended final project includes:

- eBPF monitoring programs.
- Python BCC controller.
- Process-specific monitoring.
- cgroups integration.
- Network monitoring.
- Filesystem auditing.
- Active security enforcement.
- JSON policy engine.
- Security CLI.
- Resource cleanup.
- Automated tests.
- Performance measurements.
- Installation documentation.
- Technical report.
- Final demonstration.

## 17. Project Goal

The ultimate goal is to develop a reliable,
locally executed, Linux kernel-assisted security
sandbox for untrusted Python workloads.

The project prioritizes actual kernel interaction,
measurable security enforcement, maintainable code,
and reproducible testing.

---

**Project:** KernelGuard  
**Organization:** Infotact Solutions  
**GitHub:** Shravan397/KernelGuard  
**Integration Branch:** main  
**Development Branch:** shravan-work
