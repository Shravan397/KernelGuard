# KernelGuard Project Status

**Project:** KernelGuard — eBPF-Powered Runtime Security Sandbox
**Package version:** 0.1.0
**Development branch:** `shravan-work`
**Stable branch:** `main`
**Status date:** 28 December 2026

## 1. Purpose

KernelGuard is a Linux-focused runtime security project designed to monitor selected activities of untrusted workloads and evaluate those activities against configurable security policies.

The project combines:

- Python control and runtime components.
- C/eBPF kernel event monitoring.
- Structured security event models.
- Policy validation and decision evaluation.
- Linux capability diagnostics.
- Runtime monitoring and, as a future milestone, kernel-backed enforcement.

The implementation distinguishes observation, policy evaluation, and kernel enforcement. These are separate capabilities and must be reported independently.

A working event monitor does not automatically mean that an operation can be blocked. Likewise, a policy decision of `deny` does not prove that the kernel rejected the operation.

## 2. Implementation Summary

| Component | Status |
|---|---|
| Python package foundation | Implemented |
| CLI foundation | Implemented |
| Linux capability diagnostics | Implemented |
| Security policy models | Implemented |
| Policy validation | Implemented |
| JSON policy loading | Implemented |
| Security event models | Implemented |
| Event serialization | Implemented |
| Process execution eBPF monitor | Implemented |
| Live process event collection | Verified |
| Python process event decoding | Implemented |
| Process policy decision engine | Implemented |
| Process monitoring runtime | Implemented |
| CLI process monitoring integration | Implemented |
| Network event model | Implemented |
| Network monitoring contribution | Submitted in PR #10; review and verification pending |
| Real network event delivery | Requires verification in the target WSL/Linux environment |
| Network protocol classification | Not yet verified |
| Network runtime integration | Not implemented |
| Network policy evaluation | Not implemented |
| Filesystem event monitoring | Not implemented |
| Filesystem policy evaluation | Not implemented |
| Kernel-level enforcement | Not implemented |
| Complete workload isolation | Not implemented |

The network monitor must not be described as fully implemented merely because its source code and unit tests have been submitted. Its actual kernel attachment, event delivery, data decoding, and supported behaviour must be verified.

## 3. Implemented Python Components

### 3.1 Package foundation

Location: `pyproject.toml`

- Package name: `kernelguard`.
- Version: `0.1.0`.
- Minimum Python version: 3.11.
- Console command: `kernelguard`.
- Development tools include pytest and Ruff.

### 3.2 Command-line interface

Location: `src/kernelguard/cli.py`

Implemented commands:

| Command | Behaviour |
|---|---|
| `kernelguard --version` | Displays package version |
| `kernelguard status` | Displays implementation and platform status |
| `kernelguard doctor` | Performs Linux capability diagnostics |
| `kernelguard monitor --policy PATH` | Starts process monitoring using a policy |
| `kernelguard` | Displays command help |

The monitor command connects the process runtime to the CLI and reports structured events and policy decisions.

The CLI monitoring integration currently handles process execution monitoring.

A complete workload launcher and supervisor are not yet implemented.

### 3.3 Linux capability diagnostics

Location: `src/kernelguard/diagnostics.py`

The diagnostics module performs read-only checks for:

- Linux platform availability.
- Kernel BTF information.
- BPF filesystem mounting.
- Tracepoint accessibility.
- cgroup v2 mounting and exposed controllers.
- Unprivileged BPF loading configuration.

Each diagnostic reports:

- `AVAILABLE`
- `UNAVAILABLE`
- `UNKNOWN`

These checks describe observed capabilities. They do not prove that a particular enforcement mechanism is operational.

The availability of a kernel feature must be verified on the actual host where KernelGuard is executed.

### 3.4 Security policy models

Location: `src/kernelguard/policy/models.py`

The policy model defines four actions:

- `allow`
- `deny`
- `alert`
- `audit`

It also defines:

- `ProcessRule` for executable paths.
- `NetworkRule` for destination CIDRs and optional ports.
- `FilesystemRule` for filesystem paths and write operations.
- `SandboxPolicy` for policy metadata, default action, and rule collections.

The policy data classes are immutable and use tuples for rule collections.

The existence of network and filesystem models does not mean those event types are currently enforced or evaluated.

### 3.5 Policy validation

Location: `src/kernelguard/policy/validator.py`

The validator checks policy structure and supported values, including:

- Policy object type and name.
- Supported policy version.
- Policy action values.
- Network CIDR syntax and port range.
- Supported network protocol.
- Absolute filesystem paths.
- Path traversal and null-byte restrictions.
- Absolute executable paths.
- Rule collection types.

Invalid policy data raises `PolicyValidationError`.

### 3.6 JSON policy loading

Location: `src/kernelguard/policy/loader.py`

The loader:

- Reads UTF-8 policy files.
- Parses JSON into Python objects.
- Rejects duplicate JSON object keys.
- Checks required and unknown fields.
- Parses process, network, and filesystem rules.
- Applies supported defaults.
- Converts rule lists into immutable tuples.
- Validates the resulting policy.

Loading failures are reported through `PolicyLoadError`.

The loader supports the policy data model. Actual evaluation is currently implemented only for process execution events.

### 3.7 Process policy decision engine

Location: `src/kernelguard/policy/engine.py`

The decision engine supports `PROCESS_EXEC` events.

Evaluation behaviour:

1. Validate the policy.
2. Confirm that the event type is supported.
3. Inspect process rules in declaration order.
4. Compare the requested executable target against each rule.
5. Return the action from the first exact match.
6. Use the configured default action when no rule matches.

The result is represented by an immutable `PolicyDecision`.

Unsupported event types, including network and filesystem events, are not evaluated by this engine and raise `NotImplementedError`.

The engine does not block the underlying operating-system operation.

### 3.8 Security event models

Location: `src/kernelguard/events/models.py`

Defined event types:

- `PROCESS_EXEC`
- `NETWORK_CONNECT`
- `FILE_WRITE`

The model also represents event sources and dispositions.

A `KernelEvent` contains structured information such as:

- Event type.
- Timestamp.
- Process and thread identifiers.
- User and group identifiers.
- Command name.
- Target resource.
- Event source.
- Event disposition.
- Optional return code.
- Event identifier.

The model validates event data during construction.

### 3.9 Event serialization

Location: `src/kernelguard/events/serializer.py`

The serializer converts validated security events into JSON-compatible dictionaries or JSON strings.

It handles UUIDs, timestamps, enumerated values, and optional JSON indentation.

## 4. Process Execution Monitoring

### 4.1 eBPF implementation

Locations:

- `ebpf/process/exec_monitor.c`
- `src/kernelguard/monitoring/process.py`

The process monitor uses BCC to load a C/eBPF program and attach it to:

`syscalls:sys_enter_execve`

The eBPF program observes execution attempts and transfers event data through a perf event buffer.

The Python monitor receives and decodes the event data into KernelGuard event objects.

### 4.2 Runtime integration

Location: `src/kernelguard/runtime/monitor.py`

`ProcessPolicyRuntime` integrates:

- The process execution monitor.
- Kernel event reception.
- Event decoding.
- Process policy evaluation.
- Structured event and decision reporting.

The runtime currently handles process execution events.

### 4.3 CLI integration

Location: `src/kernelguard/cli.py`

The CLI monitoring command starts the process policy runtime, polls for events, and reports the resulting event and decision information.

The output explicitly identifies enforcement as not applied.

### 4.4 Real environment verification

A real monitoring test was performed in the WSL2 Ubuntu environment.

The verification included:

1. Preparing kernel headers matching the running WSL kernel.
2. Importing the BCC Python bindings.
3. Loading and attaching the process monitor.
4. Generating harmless process execution activity.
5. Receiving real kernel events in Python.
6. Decoding process identifiers and executable targets.
7. Producing structured KernelGuard event output.
8. Evaluating events against a supplied process policy.
9. Stopping the monitor and cleaning up.

The observed test workload included harmless system executables such as `/usr/bin/sleep`, `/usr/bin/true`, and `/usr/bin/id`.

The monitor successfully received real kernel events. This verifies process event observation and delivery in the tested environment.

### 4.5 Event attribution qualification

At `sys_enter_execve`, the calling task's command name may still identify the caller rather than the requested executable.

KernelGuard therefore distinguishes the command name from the requested executable target.

An event at syscall entry records an execution attempt. It does not prove that the requested executable successfully started.

## 5. Network Monitoring

### 5.1 Current development status

Network monitoring is being developed as a separate component from the existing process monitor.

The network event model and policy configuration structures already exist. A network-monitoring contribution has been submitted by Ganesh in **PR #10**.

The contribution includes the following files:

- `ebpf/network/connect_monitor.c`
- `src/kernelguard/monitoring/network.py`
- `src/kernelguard/monitoring/__init__.py`
- `tests/test_ebpf_network.py`
- `docs/ebpf-network-monitor.md`

PR #10 is a submitted contribution and remains subject to review, correction, and integration. Its presence in the repository's pull requests is not proof that the network monitor has passed real kernel integration verification.

### 5.2 Proposed kernel event source

The submitted C monitor uses the syscall tracepoint:

`syscalls:sys_enter_connect`

The monitor is designed to observe connection syscall attempts and transfer event information through a BCC perf event buffer.

The submitted implementation includes handling for:

- IPv4 destination information.
- IPv6 destination information.
- Process identifiers.
- User and group identifiers.
- Process command name.
- Destination port.
- Event timestamp.
- Python-side event structure decoding.

The Python implementation defines a structure corresponding to the C event structure and includes decoding and monitor lifecycle functionality.

The actual C/Python structure alignment must be validated through real event delivery, not only through matching field declarations.

### 5.3 Connection attempt versus successful connection

The selected hook is a syscall-entry hook.

An event captured at `sys_enter_connect` represents an attempt to invoke the connection operation. It does not establish that:

- The connection succeeded.
- The remote endpoint accepted the connection.
- The socket reached an established state.
- Data was successfully transferred.

Reports and event descriptions must use the term **connection attempt** unless a separate verified mechanism establishes connection completion.

### 5.4 Protocol classification limitation

The current submitted C implementation assigns an unknown value to the protocol field:

`event.protocol = 0`

Consequently, the real kernel event currently does not establish whether the observed socket is TCP or UDP.

Synthetic Python tests that construct events with protocol values such as TCP or UDP can verify Python decoding behaviour. They do not prove that the live C/eBPF monitor identifies the protocol correctly.

Until a reliable source of protocol information is implemented and verified, the monitor must report the protocol as unknown rather than infer a value.

### 5.5 Destination port handling

The submitted Python destination-formatting implementation currently rejects destination ports less than or equal to zero.

Port zero can appear in a connection syscall attempt and should not automatically cause the captured event to be discarded.

This behaviour requires review and correction so that a valid observed attempt is not silently lost solely because its destination port is zero.

A regression test should verify the expected representation and handling of port-zero attempts.

### 5.6 Required real Linux verification

Before accepting the network monitor as verified, the following checks must be completed:

1. Confirm that the required BCC Python bindings are available.
2. Compile the actual submitted C/eBPF source against the running environment.
3. Confirm successful attachment to `syscalls:sys_enter_connect`.
4. Start the Python monitor and its perf event polling loop.
5. Create a harmless local IPv4 connection attempt.
6. Confirm that a real event is received from the kernel.
7. Verify the decoded process identifiers and destination information.
8. Verify the C/Python event structure alignment.
9. Test IPv6 event handling where the environment supports it.
10. Verify destination port zero handling.
11. Confirm that unknown protocol information remains unknown.
12. Confirm that a captured syscall-entry event is reported as an attempt, not a successful connection.
13. Confirm clean monitor shutdown and resource cleanup.

A test that only instantiates a Python event structure is not a substitute for real kernel event capture.

A test that only compiles the C program is not proof of successful attachment.

Successful attachment is not proof of event delivery.

### 5.7 PR #10 review and integration requirements

PR #10 must be reviewed against the following requirements:

- Correct tracepoint attachment and cleanup.
- IPv4 and IPv6 address decoding.
- Safe user-memory access.
- Correct C/Python structure alignment.
- Reliable perf event delivery.
- Accurate process and destination information.
- Correct handling of destination port zero.
- Honest protocol reporting.
- Clear distinction between connection attempts and successful connections.
- Unit tests for decoding and edge cases.
- Real Linux/BCC integration test evidence.
- Documentation that distinguishes verified behaviour from limitations.

The real Linux integration test included in the contribution must be executed in the target WSL/Linux environment. The existence of the test in the repository does not mean it has already passed there.

Any correction should be pushed to the existing PR branch and reviewed before integration into `shravan-work`.

### 5.8 Network monitoring versus network enforcement

Even after event capture is verified, the monitor remains observational.

The current contribution does not establish that KernelGuard can block unauthorized connections.

The following are separate unfinished capabilities:

- Network policy evaluation.
- Network policy enforcement.
- Kernel-backed network blocking.
- Integration with the process policy runtime.
- End-to-end tests proving allowed and denied network behaviour.

The network monitor must not be described as a network firewall or as an enforcement mechanism.

## 6. Filesystem Monitoring and Enforcement

Filesystem event capture has not yet been integrated.

Filesystem policy models exist, but filesystem event evaluation and kernel-level filesystem enforcement remain unimplemented.

Any future filesystem implementation must document:

- The selected kernel hook.
- The filesystem operations covered.
- The supported kernel capabilities.
- The event structure and decoding behaviour.
- The limitations of the selected hook.
- Real event delivery evidence.
- Tested behaviour and cleanup.
- Whether the implementation observes attempts or completed operations.

Filesystem monitoring and filesystem enforcement must be tracked as separate capabilities.

## 7. Enforcement and Workload Isolation

KernelGuard currently performs process event observation and policy evaluation.

It does not yet prevent the observed process execution operation.

The CLI reports:

`"enforcement": "not_applied"`

The following capabilities remain outstanding:

- Kernel-backed process execution blocking.
- Kernel-backed network restrictions.
- Kernel-backed filesystem restrictions.
- Complete workload cgroup management.
- Workload process placement before untrusted execution.
- A complete sandbox launcher.
- Child process supervision and cleanup.
- End-to-end allowed-versus-denied security tests.

A policy decision of `deny` is not proof that the kernel rejected an operation.

A monitoring event is not proof of enforcement.

A complete sandbox requires a verified mechanism that applies restrictions before or during the execution of the untrusted workload.

## 8. Environment and Platform Verification

The development environment uses Ubuntu 24.04.5 under WSL2.

Recorded kernel:

`5.15.167.4-microsoft-standard-WSL2`

The BCC build environment required matching kernel source and prepared headers.

The verified process monitoring test demonstrates that BCC compilation, kernel attachment, event delivery, and Python decoding work in this tested environment.

Previously observed limitations include BPF LSM availability and cgroup controller exposure. These findings apply to the inspected WSL configuration and must be checked again on other systems.

Network monitoring requires its own verification. Successful process-monitor attachment does not establish that the network monitor compiles, attaches, or receives events.

Kernel-dependent features must be tested against the actual running kernel and available BPF capabilities.

## 9. Automated Testing

The last recorded full test run following process runtime and CLI integration reported:

- 196 tests passed.
- 1 test skipped.
- Ruff checks passed.
- Git diff whitespace checks passed.

These results are historical verification records. They must not be presented as the current test result after later changes.

The network-monitoring contribution adds its own tests, including decoding tests and a Linux/BCC integration test guarded by environment and privilege requirements.

The existence of a guarded integration test does not prove that it has executed successfully in the current environment.

The full suite must be rerun after integrating or modifying the network-monitoring contribution.

Recommended verification commands:

```bash
python -m pytest -q
ruff check .
git diff --check
```

For the network monitor, also verify the real BCC integration test in a suitable Linux environment with the required permissions and kernel capabilities.

Test reports should identify:

- Total tests collected.
- Passed tests.
- Failed tests.
- Skipped tests.
- Whether kernel-dependent integration tests actually ran.
- Whether the test used real kernel events or synthetic data.

## 10. Development Priorities

1. Complete the review of Ganesh's network-monitoring PR #10.
2. Correct destination port-zero handling and add regression coverage.
3. Verify real BCC compilation and tracepoint attachment in WSL/Linux.
4. Execute the real local IPv4 connection integration test and capture its output.
5. Verify IPv6 behaviour where supported.
6. Keep protocol classification unknown until the live monitor can identify it reliably.
7. Confirm C/Python event structure alignment and actual perf event delivery.
8. Update network-monitor documentation to state verified behaviour and limitations.
9. Merge the network-monitoring contribution only after review and required verification.
10. Update `shravan-work` with the accepted network-monitoring implementation.
11. Integrate verified network events into the runtime.
12. Implement network policy evaluation.
13. Add filesystem monitoring.
14. Implement filesystem policy evaluation.
15. Investigate supported kernel enforcement mechanisms.
16. Implement workload scoping and lifecycle management.
17. Build a complete sandbox execution workflow.
18. Add end-to-end security tests.
19. Measure monitoring overhead.
20. Complete compatibility, installation, and delivery documentation.

## 11. Reporting Rules

All project reports must distinguish:

- A data model from a live kernel event source.
- A submitted pull request from an accepted implementation.
- A policy definition from a policy decision.
- A policy decision from actual kernel enforcement.
- A syscall-entry event from successful operation completion.
- A connection attempt from an established network connection.
- An unknown protocol from a verified TCP or UDP classification.
- A successful compilation from successful kernel attachment.
- Successful attachment from actual event delivery.
- Synthetic unit-test data from real kernel-generated events.
- Unit-test success from kernel integration verification.
- A test included in the repository from a test actually executed in the target environment.

Only behaviour supported by implementation and test evidence should be reported as complete.

Project status must be updated when a contribution is reviewed, corrected, merged, or verified. Historical test results must retain their original context and must not be silently represented as current results.

---

**Current project milestone:** Real process execution monitoring with Python policy evaluation and CLI runtime integration.

**Current network milestone:** Network connection-attempt monitoring has been submitted for review in PR #10. Real Linux/BCC verification and outstanding correctness checks are required before the contribution can be considered accepted and verified.

**Remaining major milestones:** Network runtime integration, filesystem monitoring, policy evaluation for additional event types, kernel-backed enforcement, and complete workload isolation.