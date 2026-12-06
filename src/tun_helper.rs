use std::net::Ipv4Addr;

#[cfg(not(target_os = "android"))]
pub fn create_tun(tun_ip: Ipv4Addr, mtu: u16) -> Result<tun::AsyncDevice, Box<dyn std::error::Error>> {
    let mut config = tun::Configuration::default();
    config
        .address(tun_ip)
        .netmask((255, 255, 255, 0))
        .mtu(mtu)
        .up();
    Ok(tun::create_as_async(&config)?)
}

#[cfg(target_os = "android")]
pub fn create_tun(tun_ip: Ipv4Addr, mtu: u16) -> Result<tun::AsyncDevice, Box<dyn std::error::Error>> {
    use std::ffi::CString;
    use std::os::unix::io::RawFd;
    use std::process::Command;

    #[repr(C)]
    struct IfReq {
        ifr_name: [libc::c_char; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: u32 = 0x400454ca;

    let mut fd: RawFd = -1;
    for path in ["/dev/tun", "/dev/net/tun"] {
        let c_path = CString::new(path)?;
        let opened = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR) };
        if opened >= 0 {
            fd = opened;
            break;
        }
    }
    if fd < 0 {
        return Err("Android /dev/tun açılamadı (root yetkisi gerekli)".into());
    }

    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    let name = b"tun0";
    for (i, &b) in name.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }

    let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
    if res < 0 {
        unsafe { libc::close(fd) };
        return Err("ioctl(TUNSETIFF) başarısız oldu".into());
    }

    let cidr = format!("{}/24", tun_ip);
    let _ = Command::new("ip").args(["addr", "add", &cidr, "dev", "tun0"]).status();
    let _ = Command::new("ip")
        .args(["link", "set", "dev", "tun0", "mtu", &mtu.to_string(), "up"])
        .status();

    let mut config = tun::Configuration::default();
    config.raw_fd(fd);
    Ok(tun::create_as_async(&config)?)
}
