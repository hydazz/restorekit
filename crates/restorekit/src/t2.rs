//! Erase a T2 Mac and install a prepared macOS volume group through USB Target Disk Mode.
//!
//! The firmware restore runs on the selected DFU device. Only a blank disk exposed by
//! that same ECID may be partitioned. The host needs macOS, root access and a trusted
//! image of an unconfigured installation. A macOS installer or an IPSW alone won't do.
//! ASR handles destination personalization. Missing boot resources stop the operation.

use crate::{progress::ProgressFn, Error, Obliteration, Result};
use serde::Serialize;
use std::path::Path;

#[cfg(target_os = "macos")]
mod macos;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    InspectingImage,
    RestoringFirmware,
    WaitingForDisk,
    PreparingDisk,
    Replicating,
    Verifying,
    Ejecting,
    ReadyToBoot,
    BootRequested,
    BootObserved,
}

/// Only report an observed boot when the caller independently identified the
/// running Mac. Losing the disk or receiving a reboot acknowledgement isn't proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boot {
    Manual,
    Requested,
    Observed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Image {
    pub build: String,
    pub snapshot: String,
}

#[derive(Debug)]
pub struct Outcome {
    pub wipe: Obliteration,
    pub image: Image,
    pub boot: Boot,
    /// ASR exited 1 while embedding the EFI driver after both replications.
    /// The independent destination checks still had to pass.
    pub efi_driver_warning: bool,
}

/// Resolved firmware and macOS inputs for one device in DFU.
pub struct Request<'a> {
    pub ecid: u64,
    pub ipsw: &'a Path,
    pub image: &'a Path,
    pub cache_dir: Option<&'a Path>,
    pub verbose: bool,
}

#[cfg(not(target_os = "macos"))]
fn unsupported() -> Error {
    Error::UnsupportedHost(
        "deploying a T2 macOS image requires macOS and Apple Software Restore".into(),
    )
}

/// Check the host before a frontend changes the target's boot mode.
pub fn preflight() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::preflight()
    }
    #[cfg(not(target_os = "macos"))]
    Err(unsupported())
}

/// Inspect the prepared image without selecting or changing any target.
pub fn inspect_image(image: &Path) -> Result<Image> {
    #[cfg(target_os = "macos")]
    {
        macos::inspect(image)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = image;
        Err(unsupported())
    }
}

/// Erase and deploy. The boot callback runs only after verification and safe eject.
/// It must use a connection bound to this ECID or return [`Boot::Manual`].
/// An error after erasure can leave the Mac in Target Disk Mode.
pub fn restore(
    request: Request<'_>,
    progress: ProgressFn,
    boot: impl FnOnce(u64) -> Result<Boot>,
) -> Result<Outcome> {
    if request.ecid == 0 {
        return Err(Error::MissingEcid);
    }
    preflight()?;
    #[cfg(target_os = "macos")]
    {
        macos::deploy(request, progress, boot)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (progress, boot);
        Err(unsupported())
    }
}

/// Bind the built-in reboot control while the selected ECID is still visible in
/// DFU. An ordinary hub requires its own control callback, or a manual restart.
/// Leave the cable in place through eject.
pub fn boot_control(device: &crate::Device) -> Result<impl FnOnce(u64) -> Result<Boot>> {
    use crate::{dfu::DfuVia, dongle, Connection};
    use nusb::MaybeFuture;
    let ecid = device.ecid.ok_or(Error::MissingEcid)?;
    if !device.is_t2() || !device.in_dfu() {
        return Err(Error::TargetDiskModeRequiresT2);
    }
    let via = match dongle::connection_for(device) {
        Connection::Dongle(id) => Some(DfuVia::Dongle(id)),
        Connection::Direct => {
            // connection_for can fall back to Direct on a lookup failure.
            // Require a live entry directly on a known DFU-capable port.
            let direct = nusb::list_devices()
                .wait()
                .is_ok_and(|mut list| list.any(|i| device.is_usb(&i) && i.port_chain().len() == 1));
            let mut selected = device.clone();
            crate::device::identify(std::slice::from_mut(&mut selected));
            selected
                .port
                .filter(|p| direct && p.dfu)
                .map(|p| DfuVia::Host(Some(p.rid)))
        }
        Connection::Hub => None,
    };
    Ok(move |selected| {
        if ecid != selected {
            return Err(Error::EcidNotConnected(selected));
        }
        let Some(via) = via else {
            return Ok(Boot::Manual);
        };
        crate::dfu::reboot(via, &mut |_| {})?;
        Ok(Boot::Requested)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_an_unspecified_device_before_any_operation() {
        let req = Request {
            ecid: 0,
            ipsw: Path::new("firmware"),
            image: Path::new("image"),
            cache_dir: None,
            verbose: false,
        };
        assert!(matches!(
            restore(req, &mut |_| panic!("started"), |_| panic!("rebooted")),
            Err(Error::MissingEcid)
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn unsupported_hosts_stop_before_dfu() {
        assert!(matches!(preflight(), Err(Error::UnsupportedHost(_))));
    }
}
