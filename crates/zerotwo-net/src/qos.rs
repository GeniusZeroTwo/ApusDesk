//! Best-effort video scheduling. Only QUIC transmits are marked, not discovery,
//! STUN or punch probes. A platform rejecting QoS must not prevent a connection.

#[cfg(windows)]
pub use win::Flow;
#[cfg(windows)]
mod win {
    use anyhow::{Result, ensure};
    use libloading::os::windows::{LOAD_LIBRARY_SEARCH_SYSTEM32, Library};
    use std::{ffi::c_void, net::SocketAddr};

    // qwave.dll is optional on Windows Server. Resolve the qWave API from
    // System32 at runtime, and keep it loaded until the flow handle closes.
    type Create = unsafe extern "system" fn(*const [u16; 2], *mut usize) -> i32;
    type Add = unsafe extern "system" fn(usize, usize, *const c_void, i32, u32, *mut u32) -> i32;
    type Close = unsafe extern "system" fn(usize) -> i32;
    pub struct Flow {
        _dll: Library,
        handle: usize,
        close: Close,
    }

    impl Flow {
        pub fn open(socket: usize, peer: SocketAddr) -> Result<Self> {
            const AUDIO_VIDEO: i32 = 3; // QOSTrafficTypeAudioVideo
            const NON_ADAPTIVE: u32 = 2; // QUIC owns congestion control
            let addr = socket2::SockAddr::from(peer);
            unsafe {
                let dll = Library::load_with_flags("qwave.dll", LOAD_LIBRARY_SEARCH_SYSTEM32)?;
                let create = *dll.get::<Create>(b"QOSCreateHandle")?;
                let add = *dll.get::<Add>(b"QOSAddSocketToFlow")?;
                let close = *dll.get::<Close>(b"QOSCloseHandle")?;
                let mut handle = 0;
                ensure!(create(&[1, 0], &mut handle) != 0, "QOSCreateHandle failed");
                let flow = Self {
                    _dll: dll,
                    handle,
                    close,
                };
                let mut id = 0;
                ensure!(
                    add(
                        handle,
                        socket,
                        addr.as_ptr().cast(),
                        AUDIO_VIDEO,
                        NON_ADAPTIVE,
                        &mut id
                    ) != 0,
                    "QOSAddSocketToFlow failed"
                );
                Ok(flow)
            }
        }
    }

    impl Drop for Flow {
        fn drop(&mut self) {
            // Closing the dedicated handle removes its flows.
            unsafe {
                (self.close)(self.handle);
            }
        }
    }
}

#[cfg(unix)]
pub use posix::VideoClass;
#[cfg(unix)]
mod posix {
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};

    use quinn::udp::Transmit;
    use tokio::net::UdpSocket;

    const AF41: i32 = 34 << 2;

    // Quinn 0.11 writes IP_TOS/IPV6_TCLASS per send, overriding any socket
    // default. Compose AF41 and its two ECN bits in the same control message.
    #[derive(Default)]
    pub struct VideoClass {
        disabled: [AtomicBool; 2],
    }

    #[repr(C, align(8))]
    struct Control([u8; 128]);

    impl Control {
        fn push<T: Copy>(&mut self, used: &mut usize, level: i32, kind: i32, value: T) {
            let len = size_of::<T>() as u32;
            // CMSG_SPACE includes both header and trailing alignment padding.
            // All values here are integer or packet-info structs, alignment <= 8.
            unsafe {
                let size = libc::CMSG_SPACE(len) as usize;
                let buf = &mut self.0[*used..*used + size];
                let header = buf.as_mut_ptr().cast::<libc::cmsghdr>();
                (*header).cmsg_level = level;
                (*header).cmsg_type = kind;
                (*header).cmsg_len = libc::CMSG_LEN(len) as _;
                libc::CMSG_DATA(header).cast::<T>().write_unaligned(value);
                *used += size;
            }
        }
    }

    impl VideoClass {
        pub fn send(&self, socket: &UdpSocket, tx: &Transmit<'_>) -> Option<io::Result<()>> {
            let v4 = crate::normalize_socket_addr(tx.destination).is_ipv4();
            let disabled = &self.disabled[v4 as usize];
            if disabled.load(Ordering::Relaxed) {
                return None;
            }
            let mut control = Control([0; 128]);
            let mut used = 0;
            let class = AF41 | tx.ecn.map_or(0, |ecn| ecn as i32);
            if v4 {
                control.push(&mut used, libc::IPPROTO_IP, libc::IP_TOS, class);
            } else {
                control.push(&mut used, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, class);
            }
            if let Some(size) = tx.segment_size.filter(|&s| s < tx.contents.len()) {
                #[cfg(target_os = "linux")]
                control.push(&mut used, libc::IPPROTO_UDP, libc::UDP_SEGMENT, size as u16);
                #[cfg(target_os = "macos")]
                {
                    let _ = size;
                    return None; // let Quinn handle optional Apple sendmsg_x batches
                }
            }
            match tx.src_ip {
                Some(IpAddr::V4(ip)) => {
                    let addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    };
                    #[cfg(target_os = "macos")]
                    control.push(&mut used, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, addr);
                    #[cfg(target_os = "linux")]
                    control.push(
                        &mut used,
                        libc::IPPROTO_IP,
                        libc::IP_PKTINFO,
                        libc::in_pktinfo {
                            ipi_ifindex: 0,
                            ipi_spec_dst: addr,
                            ipi_addr: libc::in_addr { s_addr: 0 },
                        },
                    );
                }
                Some(IpAddr::V6(ip)) => {
                    control.push(
                        &mut used,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_PKTINFO,
                        libc::in6_pktinfo {
                            ipi6_addr: libc::in6_addr {
                                s6_addr: ip.octets(),
                            },
                            ipi6_ifindex: 0,
                        },
                    );
                }
                None => {}
            }
            let addr = socket2::SockAddr::from(tx.destination);
            let mut vec = libc::iovec {
                iov_base: tx.contents.as_ptr().cast_mut().cast(),
                iov_len: tx.contents.len(),
            };
            // sendmsg only reads these buffers; all live until it returns.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = addr.as_ptr().cast_mut().cast();
            msg.msg_namelen = addr.len();
            msg.msg_iov = &mut vec;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr().cast();
            msg.msg_controllen = used as _;
            loop {
                if unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, 0) } >= 0 {
                    return Some(Ok(()));
                }
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => return Some(Err(err)),
                    _ => {
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                        ) {
                            disabled.store(true, Ordering::Relaxed);
                        }
                        // Reuse Quinn's native fallback for PMTU, GSO and
                        // driver-specific errors. No bytes were sent.
                        return None;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn loopback_preserves_video_class_and_quic_ecn() {
        use quinn::udp::EcnCodepoint;
        for (bind, dual_stack) in [
            ("127.0.0.1:0", false),
            ("[::1]:0", false),
            ("127.0.0.1:0", true),
        ] {
            let rx = std::net::UdpSocket::bind(bind).unwrap();
            rx.set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            let destination = rx.local_addr().unwrap();
            let (level, opt) = if destination.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_RECVTOS)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS)
            };
            let tx = UdpSocket::bind(if dual_stack { "[::]:0" } else { bind })
                .await
                .unwrap();
            let target = if dual_stack {
                std::net::SocketAddr::new(
                    std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
                    destination.port(),
                )
            } else {
                destination
            };
            let enabled = 1i32;
            let result = unsafe {
                libc::setsockopt(
                    rx.as_raw_fd(),
                    level,
                    opt,
                    (&enabled as *const i32).cast(),
                    4,
                )
            };
            assert_eq!(result, 0);
            VideoClass::default()
                .send(
                    &tx,
                    &Transmit {
                        destination: target,
                        contents: b"test",
                        segment_size: None,
                        src_ip: None,
                        ecn: Some(EcnCodepoint::Ect0),
                    },
                )
                .unwrap()
                .unwrap();
            let mut data = [0u8; 4];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: 4,
            };
            let mut control = Control([0; 128]);
            unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = control.0.as_mut_ptr().cast();
                msg.msg_controllen = control.0.len() as _;
                assert_eq!(libc::recvmsg(rx.as_raw_fd(), &mut msg, 0), 4);
                let hdr = libc::CMSG_FIRSTHDR(&msg);
                assert!(!hdr.is_null());
                let field = libc::CMSG_DATA(hdr);
                let class = if destination.is_ipv4() {
                    *field as i32
                } else {
                    field.cast::<i32>().read_unaligned()
                };
                assert_eq!(class, AF41 | 2, "{bind}");
            }
        }
    }
}
