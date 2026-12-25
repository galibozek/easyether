//! IPv4 on the Neo adapter via IP Helper: an optional static address, removed again when the
//! guard is dropped (on disconnect), or reporting the address Windows' DHCP assigned.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_INET,
};

use super::ffi::{self, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW};
use super::{CLIENT_ADAPTER_NAME, NEO_HWID, reg};
use crate::log::Logger;

/// Interface metric of the tunnel adapter: far above the automatic metrics Windows gives real
/// adapters (5 to 55), so any route through it loses against the same route via a local
/// network. The same value the Linux client uses for its routes.
const TUNNEL_METRIC: u32 = 9000;
/// IPv4 interface metric while the adapter has only a link-local address (`LinkLocalFirst`):
/// ahead of real adapters, so link-local and broadcast traffic goes into the tunnel. 1, as
/// SoftEther's client sets; VPN adapters like Radmin's use 1 too, so anything higher loses
/// the broadcasts to them.
const LINK_LOCAL_METRIC: u32 = 1;

/// Gives the adapter's IPv4 `LINK_LOCAL_METRIC` while it exists and `TUNNEL_METRIC` again
/// when dropped. Only while the adapter has nothing but a 169.254.x.x address: no DHCP server
/// means no gateway or routes from the remote network that could take over, while the low
/// priority sent link-local broadcasts (a DoIP tester looking for the car) and 169.254.x.x
/// traffic out of any other adapter without DHCP.
struct LinkLocalFirst {
    luid: u64,
    log: Logger,
}

impl LinkLocalFirst {
    fn new(luid: u64, log: &Logger) -> LinkLocalFirst {
        if set_metric(NET_LUID_LH { Value: luid }, AF_INET, LINK_LOCAL_METRIC, log) == Some(true) {
            log.info(format!(
                "'{CLIENT_ADAPTER_NAME}' has only a link-local address: it now comes first for link-local (169.254.x.x) and broadcast traffic."
            ));
        }
        LinkLocalFirst { luid, log: log.clone() }
    }
}

impl Drop for LinkLocalFirst {
    fn drop(&mut self) {
        set_metric(NET_LUID_LH { Value: self.luid }, AF_INET, TUNNEL_METRIC, &self.log);
    }
}

struct AddressGuard {
    row: Box<MIB_UNICASTIPADDRESS_ROW>,
    owned: bool,
}

// SAFETY: the row is plain data.
unsafe impl Send for AddressGuard {}

impl Drop for AddressGuard {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: the row was initialised by apply().
            unsafe { ffi::DeleteUnicastIpAddressEntry(&*self.row) };
        }
    }
}

fn neo_luid() -> io::Result<NET_LUID_LH> {
    let guid_str = reg::guid_by_component(NEO_HWID)
        .ok_or_else(|| io::Error::other(format!("'{CLIENT_ADAPTER_NAME}' not found")))?;
    let guid = ffi::parse_guid(&guid_str).ok_or_else(|| io::Error::other("invalid adapter GUID"))?;
    // SAFETY: NET_LUID_LH is a plain union; zero is valid.
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers to a GUID and a NET_LUID.
    let r = unsafe { ffi::ConvertInterfaceGuidToLuid(&guid, &mut luid) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    Ok(luid)
}

/// Every usable IPv4 address (duplicate detection finished) with its adapter's LUID.
fn unicast_ipv4() -> Vec<(NET_LUID_LH, Ipv4Addr)> {
    let mut table: *mut ffi::MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: on success the table is allocated by IP Helper and freed below.
    if unsafe { ffi::GetUnicastIpAddressTable(AF_INET, &mut table) } != 0 {
        return Vec::new();
    }
    // SAFETY: the table holds NumEntries rows; the union fields read match AF_INET rows.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
            .iter()
            .filter(|r| r.DadState == IpDadStatePreferred)
            .map(|r| {
                (
                    r.InterfaceLuid,
                    Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                )
            })
            .collect()
    };
    // SAFETY: allocated by GetUnicastIpAddressTable.
    unsafe { ffi::FreeMibTable(table.cast()) };
    rows
}

/// Usable IPv4 addresses of all adapters but loopback, with the adapter's name.
pub fn local_ipv4() -> Vec<(String, Ipv4Addr)> {
    let mut list: Vec<_> = unicast_ipv4()
        .into_iter()
        .filter(|(_, a)| !a.is_loopback())
        .map(|(luid, a)| {
            let mut alias = [0u16; 257];
            // SAFETY: the buffer holds `alias.len()` UTF-16 units, NDIS_IF_MAX_STRING_SIZE + 1.
            let r = unsafe { ffi::ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) };
            let len = alias.iter().position(|&c| c == 0).unwrap_or(0);
            let name = if r == 0 {
                String::from_utf16_lossy(&alias[..len])
            } else {
                String::new()
            };
            (name, a)
        })
        .collect();
    list.sort();
    list
}

/// The adapter's usable IPv4 addresses.
fn current_ipv4(luid: u64) -> Vec<Ipv4Addr> {
    unicast_ipv4()
        .into_iter()
        // SAFETY: NET_LUID_LH is a plain 64-bit union; reading it as its Value is always valid.
        .filter(|(l, _)| unsafe { l.Value } == luid)
        .map(|(_, a)| a)
        .collect()
}

/// Keeps the remote network from taking over this computer's routing. Windows' DHCP client
/// accepts a default gateway (and IPv6 router advertisements a default route) on the tunnel
/// adapter like on any other; with an automatic metric (Neo6 reports 100 Mbit/s) that route
/// can win against Wi-Fi, and then even the tunnel's own connection to the server would be
/// sent into the tunnel and the client could not reconnect. A fixed high metric makes every
/// local route win; where Windows supports it, default routes on the adapter are also ignored
/// outright. Router discovery is turned off as well, so router advertisements bring no IPv6
/// routes or addresses at all (link-local IPv6 keeps working). None of this stops a route to
/// a more specific prefix, which wins whatever the metric: see `RouteGuard`. Applied on every
/// connect and after the adapter was reopened, since a restarted
/// adapter loses it. Best effort.
pub fn prefer_local_networks(log: &Logger) {
    let luid = match neo_luid() {
        Ok(l) => l,
        Err(e) => {
            log.warn(format!(
                "Could not lower the route priority of '{CLIENT_ADAPTER_NAME}': {e}"
            ));
            return;
        }
    };
    // Right after the adapter was (re)enabled, its IP interfaces can appear a moment after the
    // device does: keep trying for a few seconds, but only while IPv4 is missing. IPv6 is
    // often unbound from the adapter and then never appears; waiting for it would delay every
    // connect. It gets an attempt in each round, and only IPv4 gets a warning in the end.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut pending = vec![AF_INET, AF_INET6];
    loop {
        pending.retain(|&family| set_metric(luid, family, TUNNEL_METRIC, log).is_none());
        if !pending.contains(&AF_INET) || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    if pending.contains(&AF_INET) {
        log.warn(format!(
            "'{CLIENT_ADAPTER_NAME}' has no IPv4 interface to set the route priority on: routes from the remote network may compete with local ones."
        ));
    }
}

/// One attempt for one address family. `None` when the interface does not exist (yet);
/// otherwise whether it worked (a failure is logged).
fn set_metric(luid: NET_LUID_LH, family: u16, metric: u32, log: &Logger) -> Option<bool> {
    // SAFETY: MIB_IPINTERFACE_ROW is plain old data; all-zero is a valid value.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is a valid, exclusively borrowed row for the call.
    unsafe { ffi::InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = luid;
    // SAFETY: `row` names the interface by family and LUID; the call fills in the rest.
    if unsafe { ffi::GetIpInterfaceEntry(&mut row) } != 0 {
        return None;
    }
    // SetIpInterfaceEntry rejects IPv4 rows that carry a site prefix length.
    if family == AF_INET {
        row.SitePrefixLength = 0;
    }
    row.UseAutomaticMetric = 0;
    row.Metric = metric;
    // SAFETY: `row` was filled by GetIpInterfaceEntry and only adjusted above.
    let r = unsafe { ffi::SetIpInterfaceEntry(&mut row) };
    if r != 0 {
        let e = io::Error::from_raw_os_error(r as i32);
        if metric == TUNNEL_METRIC {
            log.warn(format!(
                "Could not lower the route priority of '{CLIENT_ADAPTER_NAME}' ({e}): routes from the remote network may compete with local ones."
            ));
        } else {
            log.warn(format!(
                "Could not raise the route priority of '{CLIENT_ADAPTER_NAME}' ({e}): link-local broadcasts may leave through another adapter."
            ));
        }
        return Some(false);
    }
    // Separate calls: the metric must not depend on these, nor one of them on the other
    // (older Windows versions reject DisableDefaultRoutes).
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    // SAFETY: as above.
    let r = unsafe { ffi::SetIpInterfaceEntry(&mut row) };
    if r != 0 && family == AF_INET6 {
        log.warn(format!(
            "Could not turn off IPv6 router discovery on '{CLIENT_ADAPTER_NAME}' ({}): a router advertisement from the remote network may add IPv6 routes.",
            io::Error::from_raw_os_error(r as i32)
        ));
    }
    row.DisableDefaultRoutes = 1;
    // SAFETY: as above.
    let _ = unsafe { ffi::SetIpInterfaceEntry(&mut row) };
    Some(true)
}

/// The address in a `SOCKADDR_INET`; `None` for a family that is neither IPv4 nor IPv6.
fn inet_addr(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: every variant starts with the family, which says which one is valid; both
    // address variants are plain bytes.
    unsafe {
        match a.si_family {
            AF_INET => Some(Ipv4Addr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

/// How often the routes are checked even without a change notification.
const ROUTE_SWEEP: std::time::Duration = std::time::Duration::from_secs(2);

/// Removes routes the remote network puts on the Neo adapter (`routes::is_foreign`) for as
/// long as it lives: at once when Windows reports a route change, and every `ROUTE_SWEEP` in
/// case a notification is missed or could not be registered.
pub struct RouteGuard {
    /// From NotifyRouteChange2; null when registering failed.
    notification: ffi::HANDLE,
    /// The callback's context: a sender that wakes the sweeping thread.
    wake: *mut std::sync::mpsc::Sender<()>,
    /// Dropping it (after `wake`) ends the sweeping thread.
    _stop: std::sync::mpsc::Sender<()>,
}

// SAFETY: the handle may be used from any thread, and `wake` is only freed, once, in `drop`.
unsafe impl Send for RouteGuard {}

/// Called by Windows on one of its own threads for every route change.
unsafe extern "system" fn on_route_change(
    context: *const core::ffi::c_void,
    _row: *const ffi::MIB_IPFORWARD_ROW2,
    _kind: ffi::MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the context is the sender `RouteGuard` owns; it is freed only after the
    // notification was cancelled, which waits for running callbacks.
    let wake = unsafe { &*context.cast::<std::sync::mpsc::Sender<()>>() };
    let _ = wake.send(());
}

impl RouteGuard {
    pub fn start(log: &Logger) -> RouteGuard {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let wake = Box::into_raw(Box::new(tx.clone()));
        let mut notification: ffi::HANDLE = std::ptr::null_mut();
        // SAFETY: the callback and its context stay valid until `drop` cancels the notification.
        let r = unsafe { ffi::NotifyRouteChange2(AF_UNSPEC, Some(on_route_change), wake.cast(), 0, &mut notification) };
        if r != 0 {
            // The periodic sweep still does the work, just not at once.
            notification = std::ptr::null_mut();
        }
        let log = log.clone();
        std::thread::spawn(move || {
            use std::sync::mpsc::RecvTimeoutError::Disconnected;
            let mut luid = None;
            let mut reported = std::collections::HashSet::new();
            loop {
                sweep_routes(&mut luid, &mut reported, &log);
                if rx.recv_timeout(ROUTE_SWEEP) == Err(Disconnected) {
                    return;
                }
                // Several changes at once (and the ones our own removals cause): one sweep.
                while rx.try_recv().is_ok() {}
            }
        });
        RouteGuard {
            notification,
            wake,
            _stop: tx,
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from NotifyRouteChange2 and is cancelled once; that waits
        // for callbacks still running, so nothing uses `wake` when it is freed.
        unsafe {
            if !self.notification.is_null() {
                ffi::CancelMibChangeNotify2(self.notification);
            }
            drop(Box::from_raw(self.wake));
        }
    }
}

/// One pass over the routing table: removes the foreign routes on the Neo adapter. `luid` is
/// the adapter's, looked up once; `reported` holds the routes already logged, as a DHCP
/// server hands the same ones out again at every lease renewal.
fn sweep_routes(luid: &mut Option<u64>, reported: &mut std::collections::HashSet<String>, log: &Logger) {
    if luid.is_none() {
        // SAFETY: Value covers the whole union.
        *luid = neo_luid().ok().map(|l| unsafe { l.Value });
    }
    let Some(luid) = *luid else { return };
    let mut table: *mut ffi::MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: on success the table is allocated by IP Helper and freed below.
    if unsafe { ffi::GetIpForwardTable2(AF_UNSPEC, &mut table) } != 0 {
        return;
    }
    // SAFETY: the table holds NumEntries rows and lives until FreeMibTable below.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    for row in rows {
        // SAFETY: NET_LUID_LH is a plain 64-bit union; reading it as its Value is always valid.
        if unsafe { row.InterfaceLuid.Value } != luid {
            continue;
        }
        let Some(destination) = inet_addr(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        let prefix = row.DestinationPrefix.PrefixLength;
        let gateway = inet_addr(&row.NextHop).filter(|a| !a.is_unspecified());
        if !crate::l2::routes::is_foreign(destination, prefix, gateway.is_some()) {
            continue;
        }
        // SAFETY: a row of the table just read.
        let r = unsafe { ffi::DeleteIpForwardEntry2(row) };
        let via = gateway.map_or_else(|| "on-link".to_string(), |g| format!("via {g}"));
        let route = format!("{destination}/{prefix} {via}");
        if r != 0 {
            if reported.insert(format!("{route} failed")) {
                log.warn(format!(
                    "Could not remove the route {route} that the remote network set on '{CLIENT_ADAPTER_NAME}' ({}): this computer's traffic to it goes into the tunnel.",
                    io::Error::from_raw_os_error(r as i32)
                ));
            }
        } else if reported.insert(route.clone()) {
            log.warn(format!(
                "Removed the route {route} that the remote network set on '{CLIENT_ADAPTER_NAME}': it would send this computer's own traffic into the tunnel."
            ));
        }
    }
    // SAFETY: allocated by GetIpForwardTable2.
    unsafe { ffi::FreeMibTable(table.cast()) };
}

/// Windows runs DHCP (with the 169.254.x.x fallback) on the adapter by itself; only report
/// the address it gets.
/// With `link_local_first`, the adapter comes first (`LinkLocalFirst`) while it has only a
/// 169.254.x.x fallback address, until a DHCP lease replaces it.
pub fn start_dhcp(link_local_first: bool, log: &Logger) -> io::Result<Option<Box<dyn Send>>> {
    // SAFETY: Value covers the whole union.
    let luid = unsafe { neo_luid()?.Value };
    let first: std::sync::Arc<std::sync::Mutex<Option<LinkLocalFirst>>> = Default::default();
    let on_change = {
        let (first, log) = (first.clone(), log.clone());
        move |ip: Ipv4Addr| {
            if !link_local_first {
                return;
            }
            let mut first = first.lock().unwrap();
            if !ip.is_link_local() {
                *first = None;
            } else if first.is_none() {
                *first = Some(LinkLocalFirst::new(luid, &log));
            }
        }
    };
    let watch = crate::l2::watch_ipv4(move || current_ipv4(luid), on_change, log);
    // The watch stops first; a `LinkLocalFirst` its thread still holds goes when that ends.
    Ok(Some(Box::new((watch, first))))
}

/// Asks Windows' DHCP client for a lease on the Neo adapter now (a fresh request also after it
/// gave up and fell back to 169.254.x.x). Blocks until a lease arrives or the attempt fails.
pub fn renew_dhcp(log: &Logger) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, GetInterfaceInfo, IP_ADAPTER_INDEX_MAP, IP_INTERFACE_INFO, IpRenewAddress,
    };
    let Ok(luid) = neo_luid() else { return };
    let mut index = 0u32;
    // SAFETY: valid pointers to a NET_LUID and a u32.
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != 0 {
        return;
    }
    // IpRenewAddress takes the adapter's entry from GetInterfaceInfo (index and name).
    let mut len = 0u32;
    // SAFETY: a null table with a zero length only asks for the size needed.
    unsafe { GetInterfaceInfo(std::ptr::null_mut(), &mut len) };
    if len == 0 {
        return;
    }
    // u64 elements: aligned for the table's u32 fields.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<IP_INTERFACE_INFO>();
    // SAFETY: `buf` holds at least `len` bytes, suitably aligned.
    if unsafe { GetInterfaceInfo(info, &mut len) } != 0 {
        return;
    }
    // SAFETY: the table was filled in; its entries follow each other from `Adapter`.
    let (count, first) = unsafe {
        (
            (*info).NumAdapters.max(0) as usize,
            std::ptr::addr_of!((*info).Adapter).cast::<IP_ADAPTER_INDEX_MAP>(),
        )
    };
    for i in 0..count {
        // SAFETY: i < NumAdapters, within the table written above.
        let entry = unsafe { &*first.add(i) };
        if entry.Index == index {
            // SAFETY: a valid entry from GetInterfaceInfo.
            let r = unsafe { IpRenewAddress(entry) };
            if r != 0 {
                log.info(format!(
                    "No DHCP lease on '{CLIENT_ADAPTER_NAME}' yet ({}); asked again when the client reconnects.",
                    io::Error::from_raw_os_error(r as i32)
                ));
            }
            return;
        }
    }
}

pub fn apply(addr: Ipv4Addr, prefix: u8, link_local_first: bool, log: &Logger) -> io::Result<Box<dyn Send>> {
    let luid = neo_luid()?;

    // SAFETY: a zeroed row is valid input for InitializeUnicastIpAddressEntry.
    let mut row: Box<MIB_UNICASTIPADDRESS_ROW> = Box::new(unsafe { std::mem::zeroed() });
    // SAFETY: `row` is a valid, exclusively borrowed row for the call.
    unsafe { ffi::InitializeUnicastIpAddressEntry(&mut *row) };
    row.Address.si_family = AF_INET;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(addr.octets());
    row.InterfaceLuid = luid;
    row.OnLinkPrefixLength = prefix;
    row.DadState = IpDadStatePreferred;

    // SAFETY: row is fully initialised.
    let r = unsafe { ffi::CreateUnicastIpAddressEntry(&*row) };
    let owned = match r {
        0 => true,
        ffi::ERROR_OBJECT_ALREADY_EXISTS => {
            log.info(format!("{addr}/{prefix} is already configured on the adapter."));
            false
        }
        e => return Err(io::Error::from_raw_os_error(e as i32)),
    };
    log.info(format!("Static IPv4 {addr}/{prefix} set on '{CLIENT_ADAPTER_NAME}'."));
    let address = AddressGuard { row, owned };
    if link_local_first && addr.is_link_local() {
        // SAFETY: Value covers the whole union.
        let first = LinkLocalFirst::new(unsafe { luid.Value }, log);
        // The metric goes back first, then the address.
        return Ok(Box::new((first, address)));
    }
    Ok(Box::new(address))
}
