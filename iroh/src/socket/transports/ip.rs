use std::{
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use ipnet::{Ipv4Net, Ipv6Net};
use n0_watcher::Watchable;
use netwatch::{UdpSender, UdpSocket};
use pin_project::pin_project;
use tracing::{debug, info, trace};

use super::{RecvInfo, Transmit};
use crate::metrics::{EndpointMetrics, SocketMetrics};

#[derive(Debug)]
pub(crate) struct IpTransport {
    config: Config,
    socket: Arc<UdpSocket>,
    local_addr: Watchable<SocketAddr>,
    /// Who to wake once a closed socket is bound again.
    rebound: Arc<Mutex<Option<Waker>>>,
    metrics: Arc<SocketMetrics>,
}

impl std::fmt::Display for IpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let version = if self.config.is_ipv4() { "v4" } else { "v6" };
        write!(f, "IpTransport({version})")
    }
}

/// IP transport configuration
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Config {
    /// General IPv4 binding
    V4 {
        /// The IP address to bind on
        ip_net: Ipv4Net,
        /// The port to bind on
        port: u16,
        /// Is binding mandatory?
        is_required: bool,
        /// Is this a default route?
        is_default: bool,
    },
    /// General IPv6 binding
    V6 {
        /// The IP address to bind on
        ip_net: Ipv6Net,
        /// The scope id.
        scope_id: u32,
        /// The port to bind on
        port: u16,
        /// Is binding mandatory?
        is_required: bool,
        /// Is this a default route?
        is_default: bool,
    },
}

impl Config {
    /// Is this a v4 config.
    pub(crate) fn is_ipv4(&self) -> bool {
        matches!(self,  | Self::V4 { .. })
    }

    /// Is this a v6 config.
    pub(crate) fn is_ipv6(&self) -> bool {
        matches!(self, | Self::V6 { .. })
    }

    /// Returns the prefix len for the address.
    pub(crate) fn prefix_len(&self) -> u8 {
        match self {
            Self::V4 { ip_net, .. } => ip_net.prefix_len(),
            Self::V6 { ip_net, .. } => ip_net.prefix_len(),
        }
    }

    /// Is this a default config?
    pub(crate) fn is_default(&self) -> bool {
        match self {
            Self::V4 { is_default, .. } => *is_default,
            Self::V6 { is_default, .. } => *is_default,
        }
    }

    /// Is this bound to the unspecified address, not to one of the machine's.
    fn is_unspecified(&self) -> bool {
        SocketAddr::from(*self).ip().is_unspecified()
    }

    /// Is this required to bind.
    pub(crate) fn is_required(&self) -> bool {
        match self {
            Self::V4 { is_required, .. } => *is_required,
            Self::V6 { is_required, .. } => *is_required,
        }
    }

    pub(crate) fn is_valid_default_addr(&self, src: Option<IpAddr>, dst: SocketAddr) -> bool {
        match src {
            Some(src) => match (self, src) {
                (Self::V4 { is_default, .. }, IpAddr::V4(_)) => *is_default,
                (Self::V6 { is_default, .. }, IpAddr::V6(_)) => *is_default,
                _ => false,
            },
            None => match (self, dst) {
                (Self::V4 { is_default, .. }, SocketAddr::V4(_)) => *is_default,
                (Self::V6 { is_default, .. }, SocketAddr::V6(_)) => *is_default,
                _ => false,
            },
        }
    }

    /// Does this configuration match to send to the given `src` and `dst` address.
    pub(crate) fn is_valid_send_addr(&self, src: Option<IpAddr>, dst: SocketAddr) -> bool {
        match src {
            Some(src) => match (self, src) {
                (Self::V4 { ip_net, .. }, IpAddr::V4(src)) => {
                    ip_net.addr().is_unspecified() || ip_net.addr() == src
                }
                (Self::V6 { ip_net, .. }, IpAddr::V6(src)) => {
                    ip_net.addr().is_unspecified() || ip_net.addr() == src
                }
                _ => false,
            },
            None => {
                match (self, dst) {
                    (Self::V4 { ip_net, .. }, SocketAddr::V4(dst_v4)) => {
                        ip_net.contains(dst_v4.ip())
                    }
                    (
                        Self::V6 {
                            ip_net, scope_id, ..
                        },
                        SocketAddr::V6(dst_v6),
                    ) => {
                        if ip_net.contains(dst_v6.ip()) {
                            return true;
                        }
                        if dst_v6.ip().is_unicast_link_local() {
                            // If we have a link local interface, use the scope id
                            if *scope_id == dst_v6.scope_id() {
                                return true;
                            }
                        }
                        false
                    }
                    _ => false,
                }
            }
        }
    }
}

impl From<Config> for SocketAddr {
    fn from(value: Config) -> Self {
        match value {
            Config::V4 { ip_net, port, .. } => {
                SocketAddr::V4(SocketAddrV4::new(ip_net.addr(), port))
            }
            Config::V6 {
                ip_net,
                scope_id,
                port,
                ..
            } => SocketAddr::V6(SocketAddrV6::new(ip_net.addr(), port, 0, scope_id)),
        }
    }
}

impl IpTransport {
    pub(crate) fn bind(config: Config, metrics: Arc<SocketMetrics>) -> io::Result<Self> {
        Self::bind_with(config, None, metrics)
    }

    /// Binds to `shared_port` instead of the configured port, if there is one.
    ///
    /// Other sockets of this endpoint may then be bound to that port too, each on an address
    /// of its own. The port must come from [`free_port`].
    fn bind_with(
        config: Config,
        shared_port: Option<u16>,
        metrics: Arc<SocketMetrics>,
    ) -> io::Result<Self> {
        let mut addr: SocketAddr = config.into();
        let mut opts = netwatch::BindOptions::new();
        if let Some(port) = shared_port {
            addr.set_port(port);
            opts = opts.configure_socket(|socket, _family| allow_shared_port(&socket));
        }
        debug!(?addr, "binding");
        let socket = netwatch::UdpSocket::bind_with(addr, opts).inspect_err(|err| {
            debug!(%addr, "failed to bind: {err:#}");
        })?;
        let local_addr = socket.local_addr()?;
        debug!(%addr, %local_addr, "successfully bound");
        // Currently gets updated on manual rebind
        // TODO: update when UdpSocket under the hood rebinds automatically
        let local_addr = Watchable::new(local_addr);

        Ok(Self {
            config,
            socket: Arc::new(socket),
            local_addr,
            rebound: Default::default(),
            metrics,
        })
    }

    /// NOTE: Receiving on a closed socket will return [`Poll::Pending`] indefinitely.
    pub(super) fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        assert_eq!(bufs.len(), metas.len(), "non matching bufs & metas");
        assert_eq!(
            bufs.len(),
            recv_infos.len(),
            "non matching bufs & recv_infos"
        );
        if self.wait_while_closed(cx) {
            return Poll::Pending;
        }
        match self.socket.poll_recv_noq(cx, bufs, metas) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(n)) => {
                for i in 0..n {
                    let meta = &mut metas[i];
                    let recv_info = &mut recv_infos[i];
                    if meta.addr.is_ipv4() {
                        // The AsyncUdpSocket is an AF_INET6 socket and needs to show this
                        // as coming from an IPv4-mapped IPv6 addresses, since Noq will
                        // use those when sending on an INET6 socket.
                        let v6_ip = match meta.addr.ip() {
                            IpAddr::V4(ipv4_addr) => ipv4_addr.to_ipv6_mapped(),
                            IpAddr::V6(ipv6_addr) => ipv6_addr,
                        };
                        meta.addr = SocketAddr::new(v6_ip.into(), meta.addr.port());
                    }
                    // The transport addresses are internal to iroh and we always want those
                    // to remain the canonical address.
                    *recv_info = RecvInfo::from_addr(
                        SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port()).into(),
                    );
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    /// Whether there is nothing to read until the socket is bound again; wakes the task then.
    ///
    /// Only for a socket bound to one address, which stays closed while the machine does not
    /// have that address. Reading from it fails, and logs, each time any transport is polled.
    /// A socket bound to the unspecified address may recover by being read from.
    fn wait_while_closed(&self, cx: &Context<'_>) -> bool {
        if self.config.is_unspecified() || !self.socket.is_closed() {
            return false;
        }
        *self.rebound.lock().expect("poisoned") = Some(cx.waker().clone());
        // It may have been bound again before the waker was in place.
        self.socket.is_closed()
    }

    pub(super) fn local_addr_watch(&self) -> n0_watcher::Direct<SocketAddr> {
        self.local_addr.watch()
    }

    pub(super) fn max_receive_segments(&self) -> NonZeroUsize {
        self.socket.gro_segments()
    }

    pub(super) fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }

    pub(crate) fn bind_addr(&self) -> SocketAddr {
        self.config.into()
    }

    pub(super) fn create_network_change_sender(&self) -> IpNetworkChangeSender {
        IpNetworkChangeSender {
            config: self.config,
            socket: self.socket.clone(),
            local_addr: self.local_addr.clone(),
            rebound: self.rebound.clone(),
        }
    }

    pub(super) fn create_sender(&self) -> IpSender {
        let sender = self.socket.clone().create_sender();
        IpSender {
            config: self.config,
            socket: self.socket.clone(),
            sender,
            metrics: self.metrics.clone(),
        }
    }
}

/// Lets sockets of this endpoint be bound to one port, on different addresses.
///
/// Windows allows that as it is, and there this option would let any program take the port.
fn allow_shared_port(socket: &netwatch::SocketRef<'_>) -> io::Result<()> {
    #[cfg(unix)]
    socket2::SockRef::from(socket).set_reuse_address(true)?;
    #[cfg(not(unix))]
    let _ = socket;
    Ok(())
}

/// Returns the port of `addr`, or a random one if that is 0, once it is known to be free.
///
/// A socket with [`allow_shared_port`] does not notice when another program that allows the
/// same has the port already. A plain socket does, so this binds one for a moment.
fn free_port(addr: SocketAddr) -> io::Result<u16> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    let bound = socket.local_addr()?.as_socket();
    bound
        .map(|addr| addr.port())
        .ok_or_else(|| io::Error::other("bound to something else than an IP address"))
}

#[derive(Debug)]
pub(super) struct IpNetworkChangeSender {
    config: Config,
    socket: Arc<UdpSocket>,
    local_addr: Watchable<SocketAddr>,
    rebound: Arc<Mutex<Option<Waker>>>,
}

impl IpNetworkChangeSender {
    pub(super) fn rebind(&self) -> io::Result<()> {
        let old_addr = self.local_addr.get();
        if let Err(err) = self.socket.rebind() {
            // The machine no longer has this address, and the socket was optional.
            if err.kind() == io::ErrorKind::AddrNotAvailable
                && !self.config.is_required()
                && !self.config.is_unspecified()
            {
                debug!("not rebound, {old_addr} is gone");
                return Ok(());
            }
            return Err(err);
        }
        if let Some(waker) = self.rebound.lock().expect("poisoned").take() {
            waker.wake();
        }
        let addr = self.socket.local_addr()?;
        self.local_addr.set(addr).ok();
        trace!("rebound from {} to {}", old_addr, addr);

        Ok(())
    }

    pub(super) fn on_network_change(&self, _info: &crate::socket::Report) {
        // Nothing to do for now
    }
}

#[derive(Debug, Clone)]
#[pin_project]
pub(super) struct IpSender {
    config: Config,
    /// The socket `sender` sends on.
    socket: Arc<UdpSocket>,
    #[pin]
    sender: UdpSender,
    metrics: Arc<SocketMetrics>,
}

impl IpSender {
    pub(super) fn max_transmit_segments(&self) -> NonZeroUsize {
        self.sender.max_transmit_segments()
    }

    /// Whether this socket is the one to send from `src` to `dst`.
    ///
    /// Not while it is closed: a socket bound to an address the machine no longer has fails
    /// to rebind after a network change. Another socket, such as the one bound to the
    /// unspecified address, may still reach `dst`.
    pub(super) fn is_valid_send_addr(&self, src: Option<IpAddr>, dst: &SocketAddr) -> bool {
        self.config.is_valid_send_addr(src, *dst) && !self.socket.is_closed()
    }

    pub(super) fn is_valid_default_addr(&self, src: Option<IpAddr>, dst: &SocketAddr) -> bool {
        self.config.is_valid_default_addr(src, *dst)
    }

    /// Creates a canonical socket address.
    ///
    /// We may be asked to send IPv4-mapped IPv6 addresses.  But our sockets are configured
    /// to only send their actual family.  So we need to map those back to the canonical
    /// addresses.
    #[inline]
    fn canonical_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    pub(super) fn poll_send(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context,
        dst: SocketAddr,
        src: Option<IpAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let total_bytes = transmit.contents.len() as u64;
        let res = Pin::new(&mut self.sender).poll_send(
            &noq_udp::Transmit {
                destination: Self::canonical_addr(dst),
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: src,
            },
            cx,
        );

        match res {
            Poll::Ready(Ok(res)) => {
                match dst {
                    SocketAddr::V4(_) => {
                        self.metrics.send_ipv4.inc_by(total_bytes);
                    }
                    SocketAddr::V6(_) => {
                        self.metrics.send_ipv6.inc_by(total_bytes);
                    }
                }
                Poll::Ready(Ok(res))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct IpTransportsSender {
    /// Stored sorted by prefix len
    v4: Vec<IpSender>,
    default_v4_index: Option<usize>,
    /// Stored sorted by prefix len
    v6: Vec<IpSender>,
    default_v6_index: Option<usize>,
}

impl IpTransportsSender {
    pub(super) fn max_transmit_segments(&self) -> Option<NonZeroUsize> {
        self.v4
            .iter()
            .chain(&self.v6)
            .map(IpSender::max_transmit_segments)
            .min()
    }

    pub(super) fn v4_iter_mut(&mut self) -> impl Iterator<Item = &mut IpSender> {
        self.v4.iter_mut()
    }

    pub(super) fn v4_default_mut(&mut self) -> Option<&mut IpSender> {
        if let Some(i) = self.default_v4_index {
            return Some(&mut self.v4[i]);
        }
        None
    }

    pub(super) fn v6_iter_mut(&mut self) -> impl Iterator<Item = &mut IpSender> {
        self.v6.iter_mut()
    }

    pub(super) fn v6_default_mut(&mut self) -> Option<&mut IpSender> {
        if let Some(i) = self.default_v6_index {
            return Some(&mut self.v6[i]);
        }
        None
    }
}

#[derive(Debug)]
pub(super) struct IpTransports {
    v4: Vec<IpTransport>,
    default_v4_index: Option<usize>,
    v6: Vec<IpTransport>,
    default_v6_index: Option<usize>,
}

impl IpTransports {
    pub(super) fn create_sender(&self) -> IpTransportsSender {
        let ip_v4 = self.v4.iter().map(|t| t.create_sender()).collect();
        let ip_v6 = self.v6.iter().map(|t| t.create_sender()).collect();

        IpTransportsSender {
            v4: ip_v4,
            default_v4_index: self.default_v4_index,
            v6: ip_v6,
            default_v6_index: self.default_v6_index,
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &IpTransport> {
        self.v4.iter().chain(self.v6.iter())
    }

    /// Binds a socket for each of `configs`.
    ///
    /// A socket for one address that asks for any port gets the port of the socket bound to
    /// the unspecified address, if there is one. The peer then sees the same address and
    /// port whichever of the two a datagram leaves from. That matters during the handshake:
    /// the first datagrams have no source address and may leave from the unspecified socket,
    /// the later ones have one and leave from the socket bound to it. The peer drops them
    /// if the port changes.
    pub(super) fn bind(
        configs: impl Iterator<Item = Config>,
        metrics: &EndpointMetrics,
    ) -> io::Result<Self> {
        let configs: Vec<Config> = configs.collect();
        let wants_shared_port =
            |config: &Config| !config.is_unspecified() && SocketAddr::from(*config).port() == 0;
        // The port to share, for IPv4 and IPv6.
        let shared_port = |is_ipv4: bool| -> Option<u16> {
            let mut family = configs.iter().filter(|c| c.is_ipv4() == is_ipv4);
            let unspecified = family.clone().find(|c| c.is_unspecified())?;
            if !family.any(wants_shared_port) {
                return None;
            }
            // On an error, binding the socket itself fails too, and reports it.
            free_port((*unspecified).into()).ok()
        };
        let shared_v4 = shared_port(true);
        let shared_v6 = shared_port(false);
        let bind = |config: Config| {
            let port = if config.is_ipv4() {
                shared_v4
            } else {
                shared_v6
            };
            let port = port.filter(|_| config.is_unspecified() || wants_shared_port(&config));
            match IpTransport::bind_with(config, port, metrics.socket.clone()) {
                // Another program has this port on this one address.
                Err(err)
                    if err.kind() == io::ErrorKind::AddrInUse
                        && port.is_some()
                        && config.is_required()
                        && !config.is_unspecified() =>
                {
                    IpTransport::bind(config, metrics.socket.clone())
                }
                res => res,
            }
        };

        let mut has_v4_default = false;
        let mut ip_v4 = Vec::new();

        let mut has_v6_default = false;
        let mut ip_v6 = Vec::new();

        for config in configs {
            match bind(config) {
                Ok(transport) => {
                    if config.is_ipv4() {
                        if config.is_default() {
                            if has_v4_default {
                                return Err(io::Error::other(
                                    "can only have a single IPv4 default transport",
                                ));
                            }
                            has_v4_default = true;
                        }
                        ip_v4.push(transport);
                    } else if config.is_ipv6() {
                        if config.is_default() {
                            if has_v6_default {
                                return Err(io::Error::other(
                                    "can only have a single IPv6 default transport",
                                ));
                            }
                            has_v6_default = true;
                        }
                        ip_v6.push(transport);
                    }
                }
                Err(err) => {
                    if config.is_required() {
                        return Err(err);
                    }
                    info!("ignoring non required bind failure: {:?}", err);
                }
            }
        }

        // Sort in descending order by prefix len
        ip_v4.sort_by_key(|i| std::cmp::Reverse(i.config.prefix_len()));
        ip_v6.sort_by_key(|i| std::cmp::Reverse(i.config.prefix_len()));

        let default_v4_index = ip_v4.iter().position(|i| i.config.is_default());
        let default_v6_index = ip_v6.iter().position(|i| i.config.is_default());

        Ok(Self {
            v4: ip_v4,
            default_v4_index,
            v6: ip_v6,
            default_v6_index,
        })
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut IpTransport> {
        self.v4.iter_mut().chain(self.v6.iter_mut())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn test_bind_sorting() -> n0_error::Result {
        let has_ipv6 = tokio::net::UdpSocket::bind("[::1]:0").await.is_ok();
        eprintln!("testing with ipv6? {has_ipv6}");

        let metrics = EndpointMetrics::default();
        let config = vec![
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 8).unwrap(),
                port: 2222,
                is_required: true,
                is_default: false,
            },
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 24).unwrap(),
                port: 1111,
                is_required: true,
                is_default: true,
            },
            Config::V4 {
                ip_net: Ipv4Net::new("127.0.0.1".parse().unwrap(), 0).unwrap(),
                port: 9999,
                is_required: true,
                is_default: false,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 4).unwrap(),
                port: 2228,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: false,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 2).unwrap(),
                port: 9998,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: true,
            },
            Config::V6 {
                ip_net: Ipv6Net::new("::1".parse().unwrap(), 32).unwrap(),
                port: 1118,
                scope_id: 0,
                is_required: has_ipv6,
                is_default: false,
            },
        ];

        let transports = IpTransports::bind(config.into_iter(), &metrics)?;
        assert_eq!(transports.v4[0].config.prefix_len(), 24);
        assert_eq!(transports.v4[1].config.prefix_len(), 8);
        assert_eq!(transports.v4[2].config.prefix_len(), 0);

        assert_eq!(transports.default_v4_index, Some(0));

        if has_ipv6 {
            assert_eq!(transports.v6[0].config.prefix_len(), 32);
            assert_eq!(transports.v6[1].config.prefix_len(), 4);
            assert_eq!(transports.v6[2].config.prefix_len(), 2);

            assert_eq!(transports.default_v6_index, Some(2));
        }
        Ok(())
    }

    /// A socket whose address is gone cannot be rebound and stays closed. What it would
    /// have sent must leave from the next socket that fits.
    #[tokio::test]
    async fn test_closed_socket_is_not_selected() -> n0_error::Result {
        let config = |ip: Ipv4Addr, prefix_len, is_default| Config::V4 {
            ip_net: Ipv4Net::new(ip, prefix_len).unwrap(),
            port: 0,
            is_required: true,
            is_default,
        };
        let configs = [
            config(Ipv4Addr::LOCALHOST, 8, false),
            config(Ipv4Addr::UNSPECIFIED, 0, true),
        ];
        let transports = IpTransports::bind(configs.into_iter(), &EndpointMetrics::default())?;
        let mut sender = transports.create_sender();
        let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let mut selected = |src| {
            sender
                .v4_iter_mut()
                .find(|s| s.is_valid_send_addr(src, &dst))
                .map(|s| s.config.prefix_len())
        };
        let own = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(selected(None), Some(8));
        assert_eq!(selected(own), Some(8));

        transports.v4[0].socket.close().await;
        assert_eq!(selected(None), Some(0));
        assert_eq!(selected(own), Some(0));
        Ok(())
    }

    /// Counts how often the task that receives is woken.
    #[derive(Default)]
    struct CountingWaker(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The peer must see one port whichever socket a datagram leaves from: a connection
    /// starts on the unspecified socket when no other one is in the peer's network, and moves
    /// to the bound one as soon as the local address is known. The port must also survive
    /// the rebind after a network change.
    #[tokio::test]
    async fn test_bound_socket_shares_the_unspecified_port() -> n0_error::Result {
        let config = |ip: Ipv4Addr, prefix_len, is_default| Config::V4 {
            ip_net: Ipv4Net::new(ip, prefix_len).unwrap(),
            port: 0,
            is_required: !ip.is_loopback(),
            is_default,
        };
        // The order they are given in must not matter.
        let bound = config(Ipv4Addr::LOCALHOST, 32, false);
        let unspecified = config(Ipv4Addr::UNSPECIFIED, 0, true);
        for configs in [[bound, unspecified], [unspecified, bound]] {
            let transports = IpTransports::bind(configs.into_iter(), &EndpointMetrics::default())?;
            let ports = || -> Vec<u16> {
                let addr = |t: &IpTransport| t.socket.local_addr().unwrap().port();
                transports.iter().map(addr).collect()
            };
            let port = ports()[0];
            assert_eq!(ports(), [port, port]);
            for _ in 0..2 {
                for transport in transports.iter() {
                    transport.create_network_change_sender().rebind()?;
                }
                assert_eq!(ports(), [port, port]);
            }
            // Nobody else gets the port by accident.
            assert!(std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_err());
        }
        Ok(())
    }

    /// Reading from a socket whose address is gone waits, rather than failing each time
    /// another transport has something to read. Once the socket is bound again, the task
    /// that receives is woken and gets its datagrams.
    #[tokio::test]
    async fn test_recv_waits_while_closed() -> n0_error::Result {
        let config = Config::V4 {
            ip_net: Ipv4Net::new(Ipv4Addr::LOCALHOST, 8).unwrap(),
            port: 0,
            is_required: false,
            is_default: false,
        };
        let mut transport = IpTransport::bind(config, Default::default())?;
        let recv = |transport: &mut IpTransport, cx: &mut Context<'_>| {
            let mut buf = [0u8; 64];
            let mut bufs = [io::IoSliceMut::new(&mut buf)];
            let mut metas = [noq_udp::RecvMeta::default()];
            let from = RecvInfo::from_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into());
            transport.poll_recv(cx, &mut bufs, &mut metas, &mut [from])
        };

        transport.socket.close().await;
        let count = Arc::new(CountingWaker::default());
        let waker = count.clone().into();
        let mut cx = Context::from_waker(&waker);
        for _ in 0..3 {
            let polled = recv(&mut transport, &mut cx);
            assert!(polled.is_pending(), "{polled:?}");
        }
        assert_eq!(count.0.load(std::sync::atomic::Ordering::SeqCst), 0);

        transport.create_network_change_sender().rebind()?;
        assert!(count.0.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let peer = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        peer.send_to(b"hi", transport.socket.local_addr()?)?;
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| recv(&mut transport, cx)),
        )
        .await
        .expect("nothing received after the rebind")?;
        assert_eq!(got, 1);
        Ok(())
    }
}
