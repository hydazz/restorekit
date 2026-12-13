//! Native macOS deployment. No shell, fixed tool paths and no authorization
//! prompts from the library. The frontend arranges privileges before erasure.

use super::{Boot, Image, Outcome, Request, Stage};
use crate::{
    device, progress::ProgressFn, restore, Error, Event, Mode, Obliteration, PostRestoreAction,
    Result, Target,
};
use plist::Value;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Cursor};
use std::path::Path;
use std::process::{Command, Stdio};

mod media;
mod target;

const DISK: &str = "/usr/sbin/diskutil";
const IOREG: &str = "/usr/sbin/ioreg";
const HDI: &str = "/usr/bin/hdiutil";
const ASR: &str = "/usr/sbin/asr";
const BLESS: &str = "/usr/sbin/bless";
const SEAL: &str = "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_checkseal";
const MOUNT: &str = "/sbin/mount_apfs";
const OPENSSL: &str = "/usr/bin/openssl";

fn check(ok: bool, message: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::T2(message.into()))
    }
}

pub(super) fn preflight() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid takes no arguments and cannot fail.
    check(
        unsafe { libc::geteuid() } == 0,
        "authorize the restore as root before erasing the Mac",
    )?;
    for tool in [
        DISK,
        IOREG,
        HDI,
        ASR,
        BLESS,
        SEAL,
        MOUNT,
        "/sbin/mount",
        OPENSSL,
    ] {
        let path = Path::new(tool);
        check(
            path.is_file() && path.metadata()?.permissions().mode() & 0o111 != 0,
            &format!("{tool} is unavailable"),
        )?;
    }
    check(
        restorekit_sys::volume_personalized(None) == Some(true),
        "this host cannot verify T2 personalization",
    )?;
    target::registry()?;
    disk(&["apfs", "list", "-plist"])?;
    Ok(())
}

fn command(tool: &str) -> Command {
    let mut cmd = Command::new(tool);
    cmd.stdin(Stdio::null())
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    cmd
}

fn run(tool: &str, args: &[impl AsRef<OsStr>]) -> Result<Vec<u8>> {
    let output = command(tool).args(args).output()?;
    if !output.status.success() {
        let msg = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        return Err(Error::T2(format!(
            "{tool} ({}): {}",
            output.status,
            String::from_utf8_lossy(msg).trim()
        )));
    }
    Ok(output.stdout)
}

fn plist(tool: &str, args: &[impl AsRef<OsStr>]) -> Result<Value> {
    Value::from_reader(Cursor::new(run(tool, args)?))
        .map_err(|e| Error::T2(format!("{tool} returned an invalid property list: {e}")))
}

fn disk(args: &[&str]) -> Result<Value> {
    plist(DISK, args)
}
fn info(node: &str) -> Result<Value> {
    disk(&["info", "-plist", node])
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dictionary()?.get(key)
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    get(v, key)
        .and_then(Value::as_string)
        .ok_or_else(|| Error::T2(format!("missing {key}")))
}
fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value]> {
    get(v, key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| Error::T2(format!("missing {key} list")))
}
fn only<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    let [item] = array(v, key)? else {
        return Err(Error::T2(format!("expected one entry in {key}")));
    };
    Ok(item)
}
fn flag(v: &Value, key: &str, expected: bool) -> bool {
    get(v, key).and_then(Value::as_boolean) == Some(expected)
}
fn number(v: &Value, key: &str) -> Option<u64> {
    get(v, key)?.as_unsigned_integer()
}

pub(super) fn inspect(image: &Path) -> Result<Image> {
    let source = media::Source::attach(image)?;
    let details = source.volumes.inspect(source.temp(), None)?;
    source.detach()?;
    Ok(details)
}

// Spotlight or Disk Arbitration can briefly hold newly mounted volumes.
// Recheck ownership on each attempt, and never force the disk offline.
fn retry_unmount(mut attempt: impl FnMut() -> Result<()>) -> Result<()> {
    for _ in 0..5 {
        match attempt() {
            Err(Error::T2(e))
                if e.contains("dissented") || e.contains("busy") || e.contains("in use") =>
            {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            result => return result,
        }
    }
    attempt()
}

fn stage(progress: ProgressFn, stage: Stage) {
    progress(Event::T2Deployment { stage });
}

pub(super) fn deploy(
    req: Request<'_>,
    progress: ProgressFn,
    boot: impl FnOnce(u64) -> Result<Boot>,
) -> Result<Outcome> {
    let ecid = req.ecid;
    restore::ensure_free(ecid)?;
    let device = device::find(Target::Ecid(ecid))?;
    if !device.is_t2() || !device.in_dfu() || device.ecid != Some(ecid) {
        return Err(Error::TargetDiskModeRequiresT2);
    }
    let id = device.identity.ok_or(Error::MissingEcid)?;
    let board = device::lookup(id.cpid, id.bdid)
        .ok_or_else(|| Error::T2("unknown T2 board".into()))?
        .board
        .to_ascii_lowercase();
    stage(progress, Stage::InspectingImage);
    let source = media::Source::attach(req.image)?;
    let image = source.volumes.inspect(source.temp(), None)?;
    source.volumes.check_board(&board)?;
    source.validate()?;
    check(
        std::fs::File::open(req.ipsw)?.metadata()?.is_file(),
        "expected a firmware file",
    )?;
    stage(progress, Stage::RestoringFirmware);
    let (wipe, _lock) = restore::run(
        req.ipsw,
        ecid,
        req.cache_dir,
        Mode::Erase,
        PostRestoreAction::TargetDiskMode,
        req.verbose,
        &mut |e| {
            if !matches!(e, Event::Done) {
                progress(e);
            }
        },
        restore::RESTORE_ATTEMPTS,
    )?;
    check(
        !matches!(wipe, Obliteration::Failed { .. }),
        "the device reported a failed encryption key wipe",
    )?;
    stage(progress, Stage::WaitingForDisk);
    let target = target::Disk::wait(ecid, id.bdid, &board)?;
    if let Some(policy) = target.policy {
        progress(Event::LogLine {
            level: 2,
            line: format!("Target Disk Mode matched {board}, Secure Boot policy {policy}"),
        });
    }
    stage(progress, Stage::PreparingDisk);
    source.validate()?;
    let dest = target.partition(source.temp())?;
    stage(progress, Stage::Replicating);
    source.validate()?;
    let path = target.empty_volume(&dest)?;
    let warning = replicate(&source.volumes.system, &image.snapshot, &path, progress)?;
    stage(progress, Stage::Verifying);
    let volumes = target.volumes()?;
    let actual = volumes.inspect(source.temp(), Some((&board, ecid)))?;
    check(
        actual == image,
        "the restored build or sealed snapshot differs from the source",
    )?;
    target.recheck()?;
    source.detach()?;
    progress(Event::LogLine {
        level: 2,
        line: format!(
            "Verified macOS {} snapshot {}, destination personalization and seal",
            image.build, image.snapshot
        ),
    });
    stage(progress, Stage::Ejecting);
    target.eject()?;
    stage(progress, Stage::ReadyToBoot);
    let boot = boot(ecid).map_err(|e| {
        Error::T2(format!(
            "macOS verified and disk ejected, restart failed: {e}"
        ))
    })?;
    match boot {
        Boot::Manual => (),
        Boot::Requested => stage(progress, Stage::BootRequested),
        Boot::Observed => stage(progress, Stage::BootObserved),
    }
    progress(Event::Done);
    Ok(Outcome {
        wipe,
        image,
        boot,
        efi_driver_warning: warning,
    })
}

// ASR can finish both replications and then fail to embed an APFS EFI
// driver. Accept only that exact transcript for independent verification.
// Any other failure (including an unrelated 49197) stops before reboot.
#[derive(Default)]
struct Transcript {
    copies: usize,
    efi: bool,
    unexpected: bool,
}
impl Transcript {
    fn observe(&mut self, line: &str) {
        let line = line.trim();
        if self.efi {
            self.unexpected |= !line.is_empty();
            return;
        }
        if line.strip_prefix("Replicating ").is_some_and(|p| {
            p.ends_with("....100") && p.bytes().all(|c| c == b'.' || c.is_ascii_digit())
        }) {
            self.copies += 1;
        } else if line == "Couldn’t embed the APFS EFI driver - error 49197" && self.copies == 2 {
            self.efi = true;
        } else if !matches!(
            line,
            "" | "Validating target...done" | "Validating source...done"
        ) {
            self.unexpected = true;
        }
    }
    fn warning(&self, code: Option<i32>) -> bool {
        code == Some(1) && self.efi && !self.unexpected
    }
}

fn replicate(system: &str, snapshot: &str, path: &str, progress: ProgressFn) -> Result<bool> {
    let (read, write) = std::io::pipe()?;
    let mut child = command(ASR)
        .args([
            "restore",
            "--verbose",
            "--source",
            &format!("/dev/{system}"),
            "--toSnapshot",
            snapshot,
            "--target",
            path,
            "--erase",
            "--noprompt",
        ])
        .stdout(write.try_clone()?)
        .stderr(write)
        .spawn()?;
    let mut transcript = Transcript::default();
    let mut last = String::new();
    let stream = BufReader::new(read)
        .split(b'\n')
        .try_for_each(|bytes| -> std::io::Result<()> {
            let bytes = bytes?;
            let line = String::from_utf8_lossy(&bytes).trim().to_string();
            transcript.observe(&line);
            if !line.is_empty() {
                last.clone_from(&line);
                progress(Event::LogLine { level: 2, line });
            }
            Ok(())
        });
    let status = child.wait()?;
    stream?;
    let warning = transcript.warning(status.code());
    if !status.success() {
        let line = format!("asr {status}: {last}");
        progress(Event::LogLine {
            level: 1,
            line: line.clone(),
        });
        if !warning {
            return Err(Error::T2(line));
        }
    }
    Ok(warning)
}

#[cfg(test)]
mod tests {
    use super::*;
    const COPY: &str = "Replicating ....10....20....30....40....50....60....70....80....90....100";
    const EMBED: &str = "Couldn’t embed the APFS EFI driver - error 49197";

    #[test]
    fn only_the_observed_post_replication_efi_failure_can_proceed_to_verification() {
        let transcript = |lines: &[&str]| {
            let mut output = Transcript::default();
            for line in lines {
                output.observe(line);
            }
            output
        };
        let log = transcript(&[
            "Validating target...done",
            "Validating source...done",
            COPY,
            COPY,
            "",
            EMBED,
        ]);
        assert!(log.warning(Some(1)));
        assert!(!log.warning(None));
        assert!(!log.warning(Some(2)));
        for lines in [
            vec![EMBED, COPY, COPY],
            vec![COPY, EMBED],
            vec![COPY, COPY, "Error 49197"],
            vec![COPY, "Replicating failed....100", EMBED],
            vec![COPY, COPY, EMBED, "write timed out"],
            vec![COPY, "failed", COPY, EMBED],
            vec![COPY, COPY, COPY, EMBED],
        ] {
            assert!(!transcript(&lines).warning(Some(1)));
        }
    }

    #[test]
    fn framework_support_can_be_checked_without_touching_a_disk() {
        assert_eq!(restorekit_sys::volume_personalized(None), Some(true));
    }
}
