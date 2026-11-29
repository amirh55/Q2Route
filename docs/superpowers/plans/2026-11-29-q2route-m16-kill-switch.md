# M16 Kill Switch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans after the WFP design conflict below is resolved. Steps use checkbox syntax for tracking.

**Goal:** Fail closed when routing is absent, without changing routing behavior while healthy.

**Architecture:** Config/IPC describe intent; an injected Wfp backend owns persistent policy and an RAII dynamic-session guard. Production native operations live only in service/src/kill_switch.rs; tests inject a fake, never native WFP.

**Tech Stack:** Existing Rust workspace, windows WFP feature only, existing egui pickers.

**Spec:** User's M16 attachment pasted_content_2026-11-29_07-13-00-766_d955d3.txt.

## Global constraints
- Branch m16 from current main 57c6696 (currently version 0.4.0). No merge/push.
- Never invoke native WFP, run built app/CLI/service, manipulate service/process lifecycle, execute scripts/installer or ignored integration tests.
- No network in tests, no real ProgramData/APPDATA access, no new crates.
- Every commit ends with Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>.

## Design blocker requiring resolution before implementation
Microsoft FWPM_FILTER0 documentation expressly prohibits setting FWPM_FILTER_FLAG_PERSISTENT and FWPM_FILTER_FLAG_BOOTTIME on the same filter. The supplied design requests persistent filters which are also BOOTTIME. That literal design cannot be implemented using supported flags.

Proposed correction (not yet approved): separate boot-time and persistent filter sets with distinct deterministic filter GUIDs under fixed provider/sublayer GUIDs, installed atomically. Verify which boot-time layers/conditions support equivalent protection; do not assume ALE app-id exceptions work before BFE. Preserve the documented atomic boot-time to persistent handoff. If boot-time app exceptions cannot be equivalent, explicitly agree a narrower boot-time policy rather than silently claiming parity.

Sources:
- https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0
- https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation

## Recovery (must exist before activation)
1. UI Settings > Kill switch > off, or global banner > Turn off kill switch.
2. Elevated command prompt, from the actual service executable directory: q2route-service.exe killswitch off. Must not require running service or loading its config; remove only Q2Route-owned objects in dependency order and report failures.
3. Elevated q2route-service.exe uninstall, and installer uninstall path, perform the same cleanup before completing removal.
These are planned recovery interfaces, NOT implemented yet. Do not enable policy until emergency cleanup exists and is reviewed. Native smoke checks remain manual and not executed on the user's live machine.

## Review focus / risks
- Flags and layer compatibility, boot-time app-id availability, atomic handoff.
- Dynamic permit failure must not publish running state; Stop revokes permit before capture teardown can leak.
- Config/save/native transaction partial failures must expose truthful state and keep recovery possible.
- Persistent replacement must be transactional, never delete then leave an unprotected gap on add failure.
- Native backend must never be selected by ordinary engine tests, including old constructor paths.

## Task 1: core intent and IPC, test first
Files: core/src/config.rs, core/src/ipc.rs, corresponding tests.
- [x] Add settings kill_switch=false, kill_switch_allow_lan=true, kill_switch_apps=Vec<String> with serde defaults; validate executable path inputs.
- [x] Add SetKillSwitch { enabled, allow_lan, apps }, snapshot kill_switch_active with backward-compatible default; test old config and wire round-trips.

## Task 2: native boundary and pure policy, test first
Files: service/src/kill_switch.rs, service/Cargo.toml, service/src/lib.rs.
- [x] Define BlockSpec, fixed provider/sublayer/filter key derivation, TCP/UDP V4/V6 policy, loopback/DHCP/DHCPv6/LAN/app exceptions, permit > exception > block weights. Test all pure decisions and uniqueness.
- [x] Define injected Wfp trait and owned Send permit guard; fake records install/remove/guard lifetime and injected failures.
- [x] Implement production session/transaction/app-id RAII with windows Win32_NetworkManagement_WindowsFilteringPlatform feature only after corrected boot design approval. Never invoke it here.
- [x] Add ignored, documented native integration tests, never run.

## Task 3: engine and lifecycle, test first
Files: service/src/engine.rs, service/tests/engine.rs, CLI/service entry and uninstall implementation (locate through source inspection).
- [x] Inject Wfp; ensure every test constructor selects fake; install existing enabled policy on startup before publishing state.
- [x] Enable/disable through serialized validate/save/apply path; discover running proxy executables on enabling and persist deduplicated absolute paths.
- [x] Own permit only for successfully running capture; revoke on Stop, shutdown and drop. Fake tests cover repeated enable, failures, guard crash simulation, active snapshot and engine IPC round-trip.
- [x] Implement pure killswitch off CLI parsing, emergency standalone cleanup and shared uninstall cleanup. Inspect installer uninstall source without executing it.

## Task 4: UI, test first for pure helpers
Files: ui settings view, app global banner, snapshot fixtures, existing M14 picker integration.
- [x] Settings toggle, exact explanatory copy, LAN option, editable allowed-app list with process/exe pickers. Preserve unsaved intents safely using current request writer conventions.
- [x] Global active red banner with Start routing / Turn off kill switch.

## Task 5: verification and documentation
- [x] M16 smoke table covering routing/Stop/Start/crash/boot/off/emergency/uninstall, explicitly manual and unexecuted.
- [x] Inventory ordinary workspace tests for sockets before any full suite: current suite contains loopback fixtures. Cargo --offline does not prohibit socket use. Need authorization for loopback or isolate/adjust fixtures before satisfying full cargo test --workspace under no-network constraint.
- [x] cargo fmt --all --check; cargo clippy --workspace --all-targets --offline -- -D warnings; authorized no-network test suite; independent safety review.
- [x] Report exact SHAs, actual execution, limitations and recovery. Small commits; clean branch; no merge/push.

## Approved continuation (2026-11-29)
User approved separate persistent and boot-time sets under the same provider/sublayer, distinct fixed filter GUIDs. Persistent policy includes app-id exceptions; boot-time policy deliberately has none. Use documented boot handoff. Every install/replace/remove is one WFP transaction with abort on error. Dynamic permit outranks runtime blocks. Loopback-only test sockets are explicitly allowed; no internet tests. Recovery UI/CLI/uninstall must ship before activation.

`git rebase main` executed: already up to date. Main Cargo.toml is 0.4.1 at 57c6696 (earlier plan version observation is superseded).

Implementation in progress: core/config, native policy boundary, engine, UI have disjoint owners; parent owns emergency CLI and installer inspection. No native WFP operations performed. Installer source installer/q2route.iss [UninstallRun] invokes service `uninstall`; inspected only, never executed.

### Boot policy references and qualification
- Microsoft object-management: filters in kernel-mode layers can be boot-time; runtime filtering-layer-identifiers lists ALE_AUTH_CONNECT as kernel mode; management layer identifiers map to the same layers. Thus ALE eligibility is supported by the general rule, not a tested native boot example.
- https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/run-time-filtering-layer-identifiers
- https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-
- https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer : transport supports UDP protocol/local/remote ports; IPPACKET does not. Do not attach DHCP port conditions to IPPACKET.
- Boot-time omission of app IDs is an approved policy decision, not an asserted universal API prohibition. Persistent ALE app IDs use FwpmGetAppIdFromFileName0 blobs.
- Provider service association has conflicting official wording: object-management allows no-service-name provider persistence while FWPM_FILTER0 DISABLED text suggests otherwise. Do not claim manual-start boot protection is native-verified. Associating an auto-start-only service could defeat the required manual-start scenario; review and record the chosen behavior explicitly.
