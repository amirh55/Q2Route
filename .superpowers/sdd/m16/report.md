# M16 Kill Switch — Blocked before implementation

## Current state
- Created m16 from main 57c6696 (workspace currently 0.4.0).
- Wrote docs/superpowers/plans/2026-11-29-q2route-m16-kill-switch.md before product changes.
- Inspected existing engine constructor/lifecycle boundary and Microsoft WFP references.
- No product implementation, config/IPC/UI changes, WFP object changes or real native calls.

## Blocker
The supplied design says filters are PERSISTENT and also BOOTTIME. Microsoft FWPM_FILTER0 explicitly states these flags cannot be combined. Implementing this literally would fail native filter creation, and pretending otherwise would compromise the requested safety guarantee.
Reference: https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0
Boot handoff: https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation

Proposed correction requires confirmation: separate boot-time and persistent policy sets with distinct deterministic filter GUIDs under the Q2Route provider/sublayer, transactional replacement and documented boot-time-to-persistent handoff. Boot-time supported layers and app-id conditions must be verified before promising the same executable exceptions at boot. No silent substitution made.

## Test constraint
Existing workspace tests include loopback sockets. The current explicit no-network restriction means full workspace tests cannot simply be rerun as-is. Cargo --offline prevents dependency downloads, not test sockets. Need either explicit loopback-only permission or an agreed fixture isolation/change strategy. No tests run in this M16 attempt.

## Recovery steps required by the future implementation
These commands/interfaces do NOT exist as M16 functionality yet and have NOT been run:
1. Settings > Kill switch > off, or global banner > Turn off kill switch.
2. Elevated command prompt in the directory containing the service executable: q2route-service.exe killswitch off. Must work with the service stopped and without reading a live config, and remove only Q2Route-owned WFP objects.
3. Elevated q2route-service.exe uninstall, or installer uninstall, must invoke the same WFP cleanup and surface failures.
No Q2Route kill-switch WFP filters were installed by this work; there is nothing new to recover from this attempt.

## Verification / commits
- Product tests, native integration, GUI smoke, crash/reboot checks: not run.
- Only documentation changes are committed; commit SHA is available via git log on m16 (this report cannot contain its own content-dependent commit SHA).
- No Graphify, service lifecycle operations, process launching/killing, CLI execution, scripts, ignored tests, live config reads, merge or push.

## Next action
Resolve corrected boot-time policy and no-network test strategy before implementation. This milestone is BLOCKED, not complete.
