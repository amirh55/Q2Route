# M16 Kill switch

Status: implementation and automated verification complete on m16. Final independent re-review found no new serious issue and confirmed all four prior findings resolved. Native behavior is NOT verified on a real system.

## Built and decisions
- Rebased m16 onto main (already current), base 57c6696, workspace 0.4.1. No merge/push.
- Settings default kill_switch=false, allow_lan=true, app list empty; legacy configs and snapshots compatible; exact absolute exe path validation without file reads. SetKillSwitch IPC and kill_switch_active snapshot.
- Injected Wfp/Permit boundary. NativeWfp uses RAII sessions, enumeration, allocations and transactions; FakeWfp supports non-admin tests. Production entry selects new_native; ordinary engine constructors intentionally simulate routing and WFP for safety.
- Separate persistent ALE_AUTH_CONNECT V4/V6 TCP/UDP blocks with higher-weight loopback, DHCP/DHCPv6, optional LAN and app-id exceptions. Separate boot outbound-transport policy covers all protocols with loopback/DHCP/optional LAN, no app exceptions. Fixed provider/sublayer and distinct deterministic filter GUIDs; incompatible flags never combined.
- Install/replace/remove are single transactions; errors abort. Dynamic-session runtime permit outranks persistent blocks; boot filters are already deactivated by documented BFE handoff.
- Enable-time running proxy executable discovery; normalized union persisted. Permit lives in synchronized supervised state, revoked before stopping capture or deleting native dependencies; crash/drop supervision, startup termination handshake, disk-policy reconciliation and save-failure rollback.
- Settings controls/pickers and exact explanatory line; red global banner with start/disable actions. Serialized writer avoids stale-snapshot replacement. Compact boxed tray request payload.
- Standalone emergency CLI parsing/cleanup without IPC/config; uninstall waits for stopped service then cleanup before deletion. Installer source installer/q2route.iss invokes uninstall; inspected only.

## References / native qualification
- https://learn.microsoft.com/en-us/windows/win32/fwp/object-management : kernel-mode boot eligibility, transactions/object lifetimes.
- https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer : transport supports DHCP protocol/port conditions; IPPACKET does not. Boot transport selected for narrow DHCP policy.
- https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation : atomic boot-to-persistent startup handoff (not runtime BFE failure recovery).
- https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0 : boot/persistent flags mutually exclusive.
Provider has no serviceName to avoid making protection conditional on Q2Route auto-start. Official object-management and FILTER0 DISABLED remarks conflict on no-service-name provider loading; manual-service boot enforcement remains UNVERIFIED and needs disposable VM testing. No assertion of native enforcement follows from compilation/fake tests.

## Tests and review
- Test-first config defaults/old load/validation/roundtrip; framed IPC roundtrip and old snapshot decoding.
- Pure BlockSpec with/without LAN and apps, route weights, distinct GUIDs, normalized policy construction; fake guard lifetime and failure injection.
- Engine fake enable/start/stop/disable/repeated enable, SetKillSwitch persistence/live snapshots, drop/crash and errors. Strict test backend rejects duplicate live permits and dependency removal with active permit.
- Deterministic regression for relay exit during pending save, terminated relay publication rejection and changed disk policy at restart.
- Emergency CLI exact parsing, UI helper/serialized writer/banner payloads, tray regression.
- Independent review found four issues (native disable ordering, local unsupervised permit, startup completion race, disk reload reconciliation); fixed in 8911438 and covered by regression tests. Final read-only re-review confirmed all four resolved, with no new serious findings.
- Final cargo fmt --all --check: PASSED.
- Final cargo clippy --workspace --all-targets --offline -- -D warnings: PASSED without warnings.
- Final cargo test --workspace --offline: 577 passed, 0 failed, 3 ignored; ignored tests never run. Only approved loopback fixtures, no internet test access.
- git diff --check: PASSED.
- Test log: C:/Users/Marketing-369/AppData/Local/hermes/cache/scratch/m16-workspace-tests.log.

## Exact recovery steps (documented, NOT executed)
1. With service running: Settings > Kill switch > off, or global banner > Turn off kill switch.
2. If service stopped/crashed: elevated command prompt in the directory containing the installed executable, run q2route-service.exe killswitch off. No config load/IPC; transactionally remove only Q2Route-owned persistent/boot filters, sublayer and provider. A running service's dynamic-session references cannot be removed externally; use UI disable when routing runs.
3. Saved enabled config is unchanged by emergency cleanup and may reinstall at next startup. Disable the setting through UI before later normal restart/operation.
4. Elevated q2route-service.exe uninstall, or installer uninstall, invokes the same cleanup after stopping the service; timeout/cleanup error prevents successful uninstall. These commands are instructions for recovery, not commands run by this work.
Keep an elevated recovery prompt ready before authorized disposable-VM smoke tests. No filters were installed by this development session.

## Unverified / safety
Native install, real crash/boot protection, DHCP/LAN and executable exemptions, coexistence with security products, GUI clicks and all native ignored integration are unverified. Smoke table added with results blank. No real WFP calls, built app/service/CLI execution, service lifecycle commands, process kills, scripts/installer, live ProgramData/APPDATA/v2ray config access, Graphify, ignored tests, merge or push. Existing approved loopback test sockets only.

## Commits
- ed6f714 plan and original resolved blocker.
- d5c8663 core settings/IPC.
- 5178ccf native WFP/policy/fake.
- 5265df2 initial engine integration.
- 22d6852 UI controls/banner/writer.
- 4953fc5 emergency CLI/uninstall.
- 696a89a snapshot fixture.
- 3b85ee9 compile-time weight check.
- f33380e UI Clippy fixes/regression.
- 8911438 safety review fixes.
- Final documentation commit follows (its own content-dependent SHA is available via git log).
