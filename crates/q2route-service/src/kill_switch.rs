//! Native WFP boundary and pure kill-switch policy. Never selected implicitly by tests.
//!
//! Boot policy uses OUTBOUND_TRANSPORT V4/V6 (including non-TCP/UDP traffic),
//! with loopback/DHCP/optional LAN exceptions and deliberately no app-id exception.
//! Microsoft documents all kernel-mode layers as boot eligible; transport supports
//! protocol and local/remote ports (IPPACKET does not):
//! <https://learn.microsoft.com/en-us/windows/win32/fwp/object-management>
//! <https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer>
//! Distinct boot/persistent flags are mandatory; BFE loads persistent policy before
//! disabling boot filters during startup (not a guarantee across runtime BFE failure):
//! <https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation>
//! <https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0>
//!
//! Persistent policy blocks outbound TCP/UDP only, not ICMP or inbound traffic.
//! The provider is explicitly bound to serviceName Q2Route: boot protection requires
//! the Q2Route service configured for automatic startup. Manual-service boot
//! protection is not promised. Pure tests cannot establish boot enforcement.
//! Existing unbound providers are recreated transactionally only when their owned
//! filters/sublayer can be removed; foreign/dynamic dependencies abort and roll back.
//! Native verification requires a disposable elevated VM, never ordinary tests.
//! Do not activate this backend before CLI/UI/uninstall recovery has shipped.

use crate::engine::Result;
use q2route_core::config::Settings;
use std::sync::{Arc, Mutex};
use windows::core::GUID;

pub const PROVIDER_KEY: GUID = GUID::from_u128(0x946ee765_86f9_4ea2_a8d0_513252000001);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x946ee765_86f9_4ea2_a8d0_513252000002);
pub const BLOCK_WEIGHT: u64 = 0x1000;
pub const EXCEPTION_WEIGHT: u64 = 0x2000;
pub const ROUTING_WEIGHT: u64 = 0x3000;

pub trait Permit: Send + Sync {}
pub trait Wfp: Send + Sync {
    fn install_blocks(&self, spec: &BlockSpec) -> Result<()>;
    fn remove_all(&self) -> Result<()>;
    fn open_permit(&self) -> Result<Box<dyn Permit>>;
    /// Paths skipped during the latest installation attempt (deduplicated).
    fn skipped_apps(&self) -> Vec<String> {
        Vec::new()
    }
}

fn app_resolution_succeeded(path: &str, status: u32, skipped: &mut Vec<String>) -> bool {
    if status == 0 {
        return true;
    }
    tracing::warn!(
        path,
        status,
        "Skipping unresolved kill-switch application exception"
    );
    if !skipped.iter().any(|entry| entry == path) {
        skipped.push(path.to_owned());
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum CleanupDisposition {
    Done,
    InUse,
    Error(u32),
}
fn cleanup_disposition(status: u32, not_found: u32) -> CleanupDisposition {
    match status {
        0 => CleanupDisposition::Done,
        status if status == not_found => CleanupDisposition::Done,
        0x8032000a => CleanupDisposition::InUse, // FWP_E_IN_USE
        status => CleanupDisposition::Error(status),
    }
}
fn provider_needs_recreate(service_name: Option<&str>) -> bool {
    service_name != Some("Q2Route")
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleKind {
    Block,
    Loopback,
    Dhcp,
    Lan(String),
    App(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub key: GUID,
    pub family: Family,
    pub boot: bool,
    pub protocol: Option<u8>,
    pub kind: RuleKind,
    pub weight: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockSpec {
    pub rules: Vec<Rule>,
}
impl BlockSpec {
    pub fn from_settings(settings: &Settings) -> Self {
        let mut rules = Vec::new();
        let mut apps = settings.kill_switch_apps.clone();
        apps.sort();
        apps.dedup();
        for boot in [false, true] {
            for family in [Family::V4, Family::V6] {
                let mut app_index = 0u128;
                let mut push = |kind: RuleKind, protocol: Option<u8>| {
                    // Fixed semantic slots: optional LAN/apps never renumber base rules.
                    let index = match &kind {
                        RuleKind::Block => protocol.unwrap_or(0) as u128,
                        RuleKind::Loopback => 32,
                        RuleKind::Dhcp => 33,
                        RuleKind::Lan(cidr) => match cidr.as_str() {
                            "10.0.0.0/8" | "fc00::/7" => 64,
                            "172.16.0.0/12" | "fe80::/10" => 65,
                            "192.168.0.0/16" => 66,
                            _ => 67,
                        },
                        RuleKind::App(_) => {
                            app_index += 1;
                            1024 + app_index
                        }
                    };
                    let key = GUID::from_u128(
                        0x946ee765_86f9_4ea2_a8d1_000000000000
                            + ((boot as u128) << 40)
                            + ((family == Family::V6) as u128 * (1 << 39))
                            + index,
                    );
                    let weight = if kind == RuleKind::Block {
                        BLOCK_WEIGHT
                    } else {
                        EXCEPTION_WEIGHT
                    };
                    rules.push(Rule {
                        key,
                        family,
                        boot,
                        protocol,
                        kind,
                        weight,
                    });
                };
                if boot {
                    push(RuleKind::Block, None);
                } else {
                    for protocol in [6, 17] {
                        push(RuleKind::Block, Some(protocol));
                    }
                }
                push(RuleKind::Loopback, None);
                push(RuleKind::Dhcp, Some(17));
                if settings.kill_switch_allow_lan {
                    let ranges: &[&str] = if family == Family::V4 {
                        &[
                            "10.0.0.0/8",
                            "172.16.0.0/12",
                            "192.168.0.0/16",
                            "169.254.0.0/16",
                        ]
                    } else {
                        &["fc00::/7", "fe80::/10"]
                    };
                    for range in ranges {
                        push(RuleKind::Lan((*range).into()), None);
                    }
                }
                if !boot {
                    for app in &apps {
                        push(RuleKind::App(app.clone()), None);
                    }
                }
            }
        }
        Self { rules }
    }
}

#[derive(Default)]
struct FakeState {
    installed: Option<BlockSpec>,
    permits: usize,
    failure: Option<String>,
    events: Vec<String>,
}
#[derive(Clone, Default)]
pub struct FakeWfp {
    state: Arc<Mutex<FakeState>>,
}
impl FakeWfp {
    pub fn installed(&self) -> Option<BlockSpec> {
        self.state.lock().unwrap().installed.clone()
    }
    pub fn active_permits(&self) -> usize {
        self.state.lock().unwrap().permits
    }
    pub fn fail_next(&self, message: impl Into<String>) {
        self.state.lock().unwrap().failure = Some(message.into());
    }
    pub fn events(&self) -> Vec<String> {
        self.state.lock().unwrap().events.clone()
    }
}
struct FakePermit(Arc<Mutex<FakeState>>);
impl Permit for FakePermit {}
impl Drop for FakePermit {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.permits -= 1;
        s.events.push("revoke".into());
    }
}
impl Wfp for FakeWfp {
    fn install_blocks(&self, spec: &BlockSpec) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if let Some(e) = s.failure.take() {
            return Err(e.into());
        }
        s.installed = Some(spec.clone());
        s.events.push("install".into());
        Ok(())
    }
    fn remove_all(&self) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if let Some(e) = s.failure.take() {
            return Err(e.into());
        }
        s.installed = None;
        s.events.push("remove".into());
        Ok(())
    }
    fn open_permit(&self) -> Result<Box<dyn Permit>> {
        let mut s = self.state.lock().unwrap();
        if let Some(e) = s.failure.take() {
            return Err(e.into());
        }
        s.permits += 1;
        s.events.push("permit".into());
        Ok(Box::new(FakePermit(self.state.clone())))
    }
}

#[derive(Default)]
pub struct NativeWfp;

mod native {
    use super::*;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::{Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*};

    // NativeWfp remains a unit struct. Serialize installs and their diagnostics
    // across every native handle, since they all manage the same provider.
    static SKIPPED_APPS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn check(status: u32) -> Result<()> {
        if status == 0 {
            Ok(())
        } else {
            Err(format!("WFP error 0x{status:08x}").into())
        }
    }
    fn cleanup_object(status: u32, not_found: u32, object: &str) -> Result<()> {
        match cleanup_disposition(status, not_found) {
            CleanupDisposition::Done => Ok(()),
            CleanupDisposition::InUse => {
                tracing::warn!(
                    object,
                    "WFP object still in use; leaving dependencies and committing filter removals"
                );
                Ok(())
            }
            CleanupDisposition::Error(status) => check(status),
        }
    }
    struct Session(HANDLE);
    // An engine handle is an opaque RPC context, not a thread-affine object.
    // Owned exclusively here; WFP serializes operations, Drop closes exactly once.
    unsafe impl Send for Session {}
    unsafe impl Sync for Session {}
    impl Session {
        fn open(dynamic: bool) -> Result<Self> {
            let session = FWPM_SESSION0 {
                flags: if dynamic {
                    FWPM_SESSION_FLAG_DYNAMIC
                } else {
                    0
                },
                ..Default::default()
            };
            let mut handle = HANDLE::default();
            unsafe {
                check(FwpmEngineOpen0(
                    PCWSTR::null(),
                    10,
                    None,
                    Some(&session),
                    &mut handle,
                ))?;
            }
            Ok(Self(handle))
        }
        fn transaction(&self, f: impl FnOnce() -> Result<()>) -> Result<()> {
            unsafe {
                check(FwpmTransactionBegin0(self.0, 0))?;
            }
            let tx = Transaction(self);
            f()?;
            unsafe {
                check(FwpmTransactionCommit0(self.0))?;
            }
            std::mem::forget(tx);
            Ok(())
        }
    }
    impl Drop for Session {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
    struct Transaction<'a>(&'a Session);
    impl Drop for Transaction<'_> {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmTransactionAbort0(self.0 .0);
            }
        }
    }
    struct Allocation<T>(*mut T);
    impl<T> Drop for Allocation<T> {
        fn drop(&mut self) {
            unsafe {
                FwpmFreeMemory0(&mut self.0 as *mut _ as *mut *mut std::ffi::c_void);
            }
        }
    }
    struct Enumeration<'a>(&'a Session, HANDLE);
    impl Drop for Enumeration<'_> {
        fn drop(&mut self) {
            unsafe {
                let _ = FwpmFilterDestroyEnumHandle0(self.0 .0, self.1);
            }
        }
    }

    /// Every layer `add_rule` can place a filter in. An enumeration template
    /// must name a layer: a zero layerKey fails with FWP_E_LAYER_NOT_FOUND.
    const FILTER_LAYERS: [GUID; 4] = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    ];

    fn delete_filters(session: &Session) -> Result<()> {
        // Snapshot first: do not mutate while advancing an enumeration.
        let mut keys = Vec::new();
        for layer in FILTER_LAYERS {
            collect_filter_keys(session, layer, &mut keys)?;
        }
        for key in keys {
            unsafe {
                check(FwpmFilterDeleteByKey0(session.0, &key))?;
            }
        }
        Ok(())
    }

    fn collect_filter_keys(session: &Session, layer: GUID, keys: &mut Vec<GUID>) -> Result<()> {
        let mut provider = PROVIDER_KEY;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        unsafe {
            check(FwpmFilterCreateEnumHandle0(
                session.0,
                Some(&template),
                &mut handle,
            ))?;
        }
        let enumeration = Enumeration(session, handle);
        loop {
            let mut entries = Allocation::<*mut FWPM_FILTER0>(std::ptr::null_mut());
            let mut count = 0;
            unsafe {
                check(FwpmFilterEnum0(
                    session.0,
                    enumeration.1,
                    256,
                    &mut entries.0,
                    &mut count,
                ))?;
                for i in 0..count as usize {
                    let filter = &**entries.0.add(i);
                    if filter.subLayerKey == SUBLAYER_KEY
                        && filter.flags.0
                            & (FWPM_FILTER_FLAG_PERSISTENT.0 | FWPM_FILTER_FLAG_BOOTTIME.0)
                            != 0
                    {
                        keys.push(filter.filterKey);
                    }
                }
            }
            if count < 256 {
                break;
            }
        }
        Ok(())
    }
    fn ensure_objects(session: &Session) -> Result<()> {
        let mut provider = PROVIDER_KEY;
        let mut existing = Allocation::<FWPM_PROVIDER0>(std::ptr::null_mut());
        unsafe {
            let status = FwpmProviderGetByKey0(session.0, &provider, &mut existing.0);
            if status != 0x80320005 {
                check(status)?;
                let service = (*existing.0).serviceName;
                let name = if service.is_null() {
                    None
                } else {
                    Some(service.to_string()?)
                };
                if provider_needs_recreate(name.as_deref()) {
                    // No provider-set API exists in the Windows SDK. Recreate
                    // inside the caller's transaction; IN_USE here is fatal so
                    // any external dependencies leave the original policy intact.
                    delete_filters(session)?;
                    let status = FwpmSubLayerDeleteByKey0(session.0, &SUBLAYER_KEY);
                    if status != 0x80320007 {
                        check(status)?;
                    }
                    check(FwpmProviderDeleteByKey0(session.0, &provider))?;
                }
            }
        }
        let mut name: Vec<u16> = "Q2Route kill switch\0".encode_utf16().collect();
        let mut service_name: Vec<u16> = "Q2Route\0".encode_utf16().collect();
        let display = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_mut_ptr()),
            ..Default::default()
        };
        let p = FWPM_PROVIDER0 {
            providerKey: provider,
            displayData: display,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            serviceName: PWSTR(service_name.as_mut_ptr()),
            ..Default::default()
        };
        let s = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: display,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            weight: 0x8000,
            ..Default::default()
        };
        unsafe {
            let status = FwpmProviderAdd0(session.0, &p, None);
            if status != 0x80320009 {
                check(status)?;
            } // FWP_E_ALREADY_EXISTS
            let status = FwpmSubLayerAdd0(session.0, &s, None);
            if status != 0x80320009 {
                check(status)?;
            }
        }
        Ok(())
    }
    fn scalar(
        key: GUID,
        value: u32,
        kind: FWP_DATA_TYPE,
        match_type: FWP_MATCH_TYPE,
    ) -> FWPM_FILTER_CONDITION0 {
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: key,
            matchType: match_type,
            ..Default::default()
        };
        condition.conditionValue.r#type = kind;
        match kind {
            FWP_UINT8 => condition.conditionValue.Anonymous.uint8 = value as u8,
            FWP_UINT16 => condition.conditionValue.Anonymous.uint16 = value as u16,
            _ => condition.conditionValue.Anonymous.uint32 = value,
        }
        condition
    }

    fn add_rule(
        session: &Session,
        rule: &Rule,
        dynamic: bool,
        skipped: &mut Vec<String>,
    ) -> Result<()> {
        let mut conditions = Vec::new();
        if let Some(protocol) = rule.protocol {
            conditions.push(scalar(
                FWPM_CONDITION_IP_PROTOCOL,
                protocol as u32,
                FWP_UINT8,
                FWP_MATCH_EQUAL,
            ));
        }
        let mut v4 = FWP_V4_ADDR_AND_MASK::default();
        let mut v6 = FWP_V6_ADDR_AND_MASK::default();
        let mut app = Allocation::<FWP_BYTE_BLOB>(std::ptr::null_mut());
        match &rule.kind {
            RuleKind::Loopback => conditions.push(scalar(
                FWPM_CONDITION_FLAGS,
                FWP_CONDITION_FLAG_IS_LOOPBACK,
                FWP_UINT32,
                FWP_MATCH_FLAGS_ALL_SET,
            )),
            RuleKind::Dhcp => {
                let (local, remote) = if rule.family == Family::V4 {
                    (68, 67)
                } else {
                    (546, 547)
                };
                conditions.push(scalar(
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    local,
                    FWP_UINT16,
                    FWP_MATCH_EQUAL,
                ));
                conditions.push(scalar(
                    FWPM_CONDITION_IP_REMOTE_PORT,
                    remote,
                    FWP_UINT16,
                    FWP_MATCH_EQUAL,
                ));
            }
            RuleKind::Lan(cidr) => {
                let (address, prefix) = cidr.split_once('/').ok_or("invalid LAN CIDR")?;
                let prefix: u8 = prefix.parse()?;
                let mut c = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    ..Default::default()
                };
                if rule.family == Family::V4 {
                    v4.addr = u32::from(address.parse::<std::net::Ipv4Addr>()?);
                    v4.mask = u32::MAX << (32 - prefix);
                    c.conditionValue.r#type = FWP_V4_ADDR_MASK;
                    c.conditionValue.Anonymous.v4AddrMask = &mut v4;
                } else {
                    v6.addr = address.parse::<std::net::Ipv6Addr>()?.octets();
                    v6.prefixLength = prefix;
                    c.conditionValue.r#type = FWP_V6_ADDR_MASK;
                    c.conditionValue.Anonymous.v6AddrMask = &mut v6;
                }
                conditions.push(c);
            }
            RuleKind::App(path) => {
                if path.contains('\0') {
                    app_resolution_succeeded(path, 87, skipped); // ERROR_INVALID_PARAMETER
                    return Ok(());
                }
                let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
                let status =
                    unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut app.0) };
                if !app_resolution_succeeded(path, status, skipped) {
                    return Ok(());
                }
                let mut c = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    ..Default::default()
                };
                c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                c.conditionValue.Anonymous.byteBlob = app.0;
                conditions.push(c);
            }
            RuleKind::Block => {}
        }
        let mut provider = PROVIDER_KEY;
        let mut weight = rule.weight;
        let mut filter = FWPM_FILTER0 {
            filterKey: if dynamic { GUID::zeroed() } else { rule.key },
            providerKey: &mut provider,
            subLayerKey: SUBLAYER_KEY,
            // Boot uses a kernel transport layer, not ALE/app-id authorization.
            layerKey: match (rule.boot, rule.family) {
                (true, Family::V4) => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                (true, Family::V6) => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                (false, Family::V4) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                (false, Family::V6) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            },
            flags: if dynamic {
                FWPM_FILTER_FLAGS(0)
            } else if rule.boot {
                FWPM_FILTER_FLAG_BOOTTIME
            } else {
                FWPM_FILTER_FLAG_PERSISTENT
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        filter.weight.r#type = FWP_UINT64;
        filter.weight.Anonymous.uint64 = &mut weight;
        filter.action.r#type = if rule.kind == RuleKind::Block && !dynamic {
            FWP_ACTION_BLOCK
        } else {
            FWP_ACTION_PERMIT
        };
        unsafe { check(FwpmFilterAdd0(session.0, &filter, None, None)) }
    }
    struct NativePermit {
        _session: Session,
    }
    impl Permit for NativePermit {}
    impl Wfp for NativeWfp {
        fn skipped_apps(&self) -> Vec<String> {
            SKIPPED_APPS.lock().unwrap().clone()
        }
        fn install_blocks(&self, spec: &BlockSpec) -> Result<()> {
            let mut skipped = SKIPPED_APPS.lock().unwrap();
            skipped.clear();
            let session = Session::open(false)?;
            session.transaction(|| {
                ensure_objects(&session)?;
                delete_filters(&session)?;
                for rule in &spec.rules {
                    add_rule(&session, rule, false, &mut skipped)?;
                }
                Ok(())
            })
        }
        fn remove_all(&self) -> Result<()> {
            let session = Session::open(false)?;
            session.transaction(|| {
                delete_filters(&session)?;
                unsafe {
                    let status = FwpmSubLayerDeleteByKey0(session.0, &SUBLAYER_KEY);
                    cleanup_object(status, 0x80320007, "sublayer")?;
                    let status = FwpmProviderDeleteByKey0(session.0, &PROVIDER_KEY);
                    cleanup_object(status, 0x80320005, "provider")?;
                }
                Ok(())
            })
        }
        fn open_permit(&self) -> Result<Box<dyn Permit>> {
            let session = Session::open(true)?;
            session.transaction(|| {
                for family in [Family::V4, Family::V6] {
                    add_rule(
                        &session,
                        &Rule {
                            key: GUID::zeroed(),
                            family,
                            boot: false,
                            protocol: None,
                            kind: RuleKind::Block,
                            weight: ROUTING_WEIGHT,
                        },
                        true,
                        &mut Vec::new(),
                    )?;
                }
                Ok(())
            })?;
            Ok(Box::new(NativePermit { _session: session }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn settings(lan: bool, apps: Vec<String>) -> Settings {
        Settings {
            kill_switch_allow_lan: lan,
            kill_switch_apps: apps,
            ..Settings::default()
        }
    }

    #[test]
    fn policy_separates_boot_and_runtime_and_orders_weights() {
        let plain = BlockSpec::from_settings(&settings(false, vec![]));
        let full = BlockSpec::from_settings(&settings(true, vec![r"C:\proxy.exe".into()]));
        const { assert!(BLOCK_WEIGHT < EXCEPTION_WEIGHT && EXCEPTION_WEIGHT < ROUTING_WEIGHT) };
        assert_eq!(
            plain
                .rules
                .iter()
                .filter(|r| r.kind == RuleKind::Block && !r.boot)
                .count(),
            4
        );
        assert_eq!(
            plain
                .rules
                .iter()
                .filter(|r| r.kind == RuleKind::Block && r.boot)
                .count(),
            2
        );
        assert!(!plain
            .rules
            .iter()
            .any(|r| matches!(r.kind, RuleKind::Lan(_) | RuleKind::App(_))));
        for family in [Family::V4, Family::V6] {
            for boot in [false, true] {
                assert!(full
                    .rules
                    .iter()
                    .any(|r| r.family == family && r.boot == boot && r.kind == RuleKind::Loopback));
                assert!(full
                    .rules
                    .iter()
                    .any(|r| r.family == family && r.boot == boot && r.kind == RuleKind::Dhcp));
            }
        }
        assert_eq!(
            full.rules
                .iter()
                .filter(|r| matches!(r.kind, RuleKind::App(_)))
                .count(),
            2
        );
        assert!(!full
            .rules
            .iter()
            .any(|r| r.boot && matches!(r.kind, RuleKind::App(_))));
        let keys: HashSet<_> = full.rules.iter().map(|r| r.key).collect();
        assert_eq!(keys.len(), full.rules.len());
        assert!(!keys.contains(&PROVIDER_KEY));
        assert!(!keys.contains(&SUBLAYER_KEY));
        assert_eq!(
            full,
            BlockSpec::from_settings(&settings(true, vec![r"C:\proxy.exe".into()]))
        );
    }

    #[test]
    fn fake_guard_lifetime_and_failures_are_pure() {
        let fake = FakeWfp::default();
        let spec = BlockSpec::from_settings(&settings(false, vec![]));
        fake.install_blocks(&spec).unwrap();
        assert_eq!(fake.installed(), Some(spec.clone()));
        let permit = fake.open_permit().unwrap();
        assert_eq!(fake.active_permits(), 1);
        drop(permit);
        assert_eq!(fake.active_permits(), 0);
        fake.fail_next("install failure");
        assert!(fake.install_blocks(&spec).is_err());
        assert_eq!(fake.installed(), Some(spec));
        fake.fail_next("permit failure");
        assert!(fake.open_permit().is_err());
        fake.fail_next("remove failure");
        assert!(fake.remove_all().is_err());
        assert!(fake.installed().is_some());
        fake.remove_all().unwrap();
        assert!(fake.installed().is_none());
    }

    #[test]
    fn fixed_keys_and_app_dedup_survive_optional_policy_changes() {
        let plain = BlockSpec::from_settings(&settings(false, vec![]));
        let full = BlockSpec::from_settings(&settings(
            true,
            vec!["C:\\proxy.exe".into(), "C:\\proxy.exe".into()],
        ));
        for rule in &plain.rules {
            let equivalent = full
                .rules
                .iter()
                .find(|candidate| {
                    candidate.boot == rule.boot
                        && candidate.family == rule.family
                        && candidate.kind == rule.kind
                        && candidate.protocol == rule.protocol
                })
                .unwrap();
            assert_eq!(rule.key, equivalent.key);
            assert_eq!(
                rule.weight,
                if rule.kind == RuleKind::Block {
                    BLOCK_WEIGHT
                } else {
                    EXCEPTION_WEIGHT
                }
            );
        }
        assert_eq!(
            full.rules
                .iter()
                .filter(|r| matches!(r.kind, RuleKind::Lan(_)))
                .count(),
            12
        );
        assert_eq!(
            full.rules
                .iter()
                .filter(|r| matches!(r.kind, RuleKind::App(_)))
                .count(),
            2
        );
        assert!(full
            .rules
            .iter()
            .filter(|r| r.boot && r.kind == RuleKind::Block)
            .all(|r| r.protocol.is_none()));
        let fake = FakeWfp::default();
        fake.install_blocks(&plain).unwrap();
        let guard = fake.open_permit().unwrap();
        fake.install_blocks(&full).unwrap();
        assert_eq!(fake.active_permits(), 1);
        drop(fake);
        drop(guard); // Guard owns state independently of the backend lifetime.
    }

    #[test]
    fn missing_app_skips_only_its_rules_and_keeps_block_policy() {
        let missing = r"C:\missing\proxy.exe";
        let spec = BlockSpec::from_settings(&settings(false, vec![missing.into()]));
        let mut skipped = Vec::new();
        let installed: Vec<_> = spec
            .rules
            .iter()
            .filter(|rule| match &rule.kind {
                RuleKind::App(path) => app_resolution_succeeded(path, 2, &mut skipped),
                _ => true,
            })
            .collect();
        assert_eq!(skipped, vec![missing.to_string()]);
        assert!(!installed
            .iter()
            .any(|rule| matches!(rule.kind, RuleKind::App(_))));
        assert_eq!(
            installed
                .iter()
                .filter(|rule| rule.kind == RuleKind::Block)
                .count(),
            6
        );
        assert!(app_resolution_succeeded(r"C:\present.exe", 0, &mut skipped));
        assert!(FakeWfp::default().skipped_apps().is_empty());
    }

    #[test]
    fn cleanup_in_use_is_tolerated_but_unexpected_failures_abort() {
        for not_found in [0x80320007, 0x80320005] {
            assert_eq!(cleanup_disposition(0, not_found), CleanupDisposition::Done);
            assert_eq!(
                cleanup_disposition(not_found, not_found),
                CleanupDisposition::Done
            );
            assert_eq!(
                cleanup_disposition(0x8032000a, not_found),
                CleanupDisposition::InUse
            );
            assert_eq!(
                cleanup_disposition(5, not_found),
                CleanupDisposition::Error(5)
            );
        }
    }

    #[test]
    fn provider_requires_q2route_service_binding() {
        assert!(provider_needs_recreate(None));
        assert!(provider_needs_recreate(Some("Other")));
        assert!(!provider_needs_recreate(Some("Q2Route")));
    }

    #[test]
    fn boundaries_are_send_sync() {
        fn check<T: Send + Sync>() {}
        check::<NativeWfp>();
        check::<FakeWfp>();
        check::<Box<dyn Permit>>();
    }

    /// MANUAL ONLY: modifies machine-wide persistent and boot WFP policy.
    /// Requires an isolated elevated VM and working CLI/UI recovery. Never run in CI.
    #[test]
    #[ignore = "native WFP modifies live machine policy; manual isolated VM only"]
    fn native_install_replace_permit_remove() {
        let native = NativeWfp;
        let first = BlockSpec::from_settings(&settings(false, vec![]));
        native.install_blocks(&first).unwrap();
        let permit = native.open_permit().unwrap();
        native
            .install_blocks(&BlockSpec::from_settings(&settings(true, vec![])))
            .unwrap();
        drop(permit);
        native.remove_all().unwrap();
    }
}
