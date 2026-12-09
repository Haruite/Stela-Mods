//! A named UEFI entry for Stela on a shared ESP. BootOrder is append-only here.
use super::host::BootPartition;
use anyhow::{Context, Result, ensure};
use stela_formats::payload::gpt::Guid;
use stela_loader::firmware_boot::{self, LoadOption};

pub(super) const LOADER: &str = "EFI/stela/stela.efi";
const ORDER: &str = "BootOrder";
const LABEL: &str = "Stela";
/// Nonvolatile, accessible at boot and at runtime.
const BOOT_ATTRIBUTES: u32 = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Variable {
    attributes: u32,
    bytes: Vec<u8>,
}

trait Variables {
    fn read(&self, name: &str) -> Result<Option<Variable>>;
    fn write(&self, name: &str, value: &Variable) -> Result<()>;
    fn remove(&self, name: &str) -> Result<()>;
}

pub(super) struct Firmware(Box<dyn Variables>);

impl Firmware {
    pub(super) fn open() -> Result<Self> {
        let variables = platform()?;
        order(variables.read(ORDER)?.as_ref())?;
        Ok(Self(variables))
    }

    pub(super) fn install(&self, partition: &BootPartition) -> Result<String> {
        let (number, label) = register(self.0.as_ref(), partition)?;
        Ok(format!("{label} ({})", firmware_boot::variable(number)))
    }
}

fn order(variable: Option<&Variable>) -> Result<Vec<u16>> {
    let bytes = variable.map_or(&[][..], |value| value.bytes.as_slice());
    ensure!(
        bytes.len().is_multiple_of(2),
        "UEFI BootOrder has an invalid length"
    );
    Ok(firmware_boot::order(bytes))
}

fn path(partition: &BootPartition) -> Result<(Vec<u8>, Vec<u8>)> {
    let BootPartition {
        number,
        guid,
        kind,
        offset,
        bytes,
        sector,
    } = *partition;
    ensure!(
        kind == Guid::ESP
            && !guid.is_zero()
            && number != 0
            && sector != 0
            && bytes != 0
            && offset.is_multiple_of(sector)
            && bytes.is_multiple_of(sector),
        "invalid GPT geometry for a UEFI system partition"
    );
    // UEFI 2.11 §10.3.5: HD(GPT)/File/End Entire, with the GPT GUID in wire order.
    let mut device = vec![0x04, 0x01, 42, 0];
    device.extend(number.to_le_bytes());
    device.extend((offset / sector).to_le_bytes());
    device.extend((bytes / sector).to_le_bytes());
    device.extend(guid.0);
    device.extend([2, 2]);
    let name = format!("\\{}", LOADER.replace('/', "\\"));
    let encoded: Vec<_> = name
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut file = vec![0x04, 0x04];
    file.extend(u16::try_from(4 + encoded.len())?.to_le_bytes());
    file.extend(encoded);
    device.extend_from_slice(&file);
    device.extend([0x7f, 0xff, 4, 0]);
    Ok((device, file))
}

fn register(variables: &dyn Variables, partition: &BootPartition) -> Result<(u16, String)> {
    let (device, file) = path(partition)?;
    let before = variables.read(ORDER)?;
    let entries = order(before.as_ref())?;
    for &number in &entries {
        if let Some(value) = variables.read(&firmware_boot::variable(number))?
            && let Ok(entry) = LoadOption::parse(&value.bytes)
            && entry.listed()
            && entry.on_disk()
            && entry.starts_from(&device)
            && entry
                .device_path
                .get(entry.device_path.len().saturating_sub(file.len())..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(&file))
        {
            return Ok((number, entry.description));
        }
    }
    let mut free = None;
    for number in 0..=u16::MAX {
        if !entries.contains(&number) && variables.read(&firmware_boot::variable(number))?.is_none()
        {
            free = Some(number);
            break;
        }
    }
    let number = free.context("the firmware has no free Boot#### variable")?;
    let name = firmware_boot::variable(number);
    let mut bytes = 1u32.to_le_bytes().to_vec(); // LOAD_OPTION_ACTIVE
    bytes.extend(u16::try_from(device.len())?.to_le_bytes());
    bytes.extend(LABEL.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    bytes.extend(device);
    let option = Variable {
        attributes: BOOT_ATTRIBUTES,
        bytes,
    };
    let mut after = Variable {
        attributes: before
            .as_ref()
            .map_or(BOOT_ATTRIBUTES, |value| value.attributes),
        bytes: before
            .as_ref()
            .map_or_else(Vec::new, |value| value.bytes.clone()),
    };
    after.bytes.extend(number.to_le_bytes());
    ensure!(
        variables.read(&name)?.is_none(),
        "UEFI variable {name} became occupied"
    );
    let appended = (|| -> Result<()> {
        variables.write(&name, &option)?;
        ensure!(
            variables.read(&name)?.as_ref() == Some(&option),
            "firmware did not retain {name}"
        );
        ensure!(
            variables.read(ORDER)? == before,
            "UEFI BootOrder changed during installation"
        );
        variables.write(ORDER, &after)?;
        ensure!(
            variables.read(ORDER)?.as_ref() == Some(&after),
            "firmware did not retain the appended BootOrder"
        );
        Ok(())
    })();
    if let Err(error) = appended {
        // A failed order update may still have reached firmware. Remove only
        // our orphaned variable and only after checking it is unreferenced.
        if let Ok(current) = variables.read(ORDER)
            && let Ok(current) = order(current.as_ref())
            && !current.contains(&number)
            && variables
                .read(&name)
                .is_ok_and(|value| value.as_ref() == Some(&option))
        {
            variables
                .remove(&name)
                .with_context(|| format!("{error:#}; could not remove {name}"))?;
        }
        return Err(error);
    }
    Ok((number, LABEL.into()))
}

#[cfg(target_os = "linux")]
fn platform() -> Result<Box<dyn Variables>> {
    use std::fs::{self, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::path::PathBuf;

    struct Efivars(PathBuf);

    fn variable_name(name: &str) -> String {
        format!("{name}-8be4df61-93ca-11d2-aa0d-00e098032b8c")
    }

    impl Variables for Efivars {
        fn read(&self, name: &str) -> Result<Option<Variable>> {
            let bytes = match fs::read(self.0.join(variable_name(name))) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot read UEFI variable {name}"));
                }
            };
            let attributes = bytes
                .get(..4)
                .context("efivarfs variable has no attribute field")?;
            Ok(Some(Variable {
                attributes: u32::from_le_bytes(attributes.try_into()?),
                bytes: bytes[4..].to_vec(),
            }))
        }

        fn write(&self, name: &str, value: &Variable) -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.0.join(variable_name(name)))
                .with_context(|| format!("cannot open UEFI variable {name}"))?;
            // efivarfs consumes the attributes and value in one write.
            let mut bytes = value.attributes.to_le_bytes().to_vec();
            bytes.extend_from_slice(&value.bytes);
            let count = file
                .write(&bytes)
                .with_context(|| format!("cannot write UEFI variable {name}"))?;
            ensure!(count == bytes.len(), "short write to UEFI variable {name}");
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<()> {
            Ok(fs::remove_file(self.0.join(variable_name(name)))?)
        }
    }

    const ROOT: &str = "/sys/firmware/efi/efivars";
    const EFIVARFS_MAGIC: u32 = 0xde5e81e4;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the pathname is terminated and stat points to a writable buffer.
    let mounted = unsafe {
        libc::statfs(c"/sys/firmware/efi/efivars".as_ptr(), stat.as_mut_ptr()) == 0
            && stat.assume_init().f_type as u32 == EFIVARFS_MAGIC
    };
    ensure!(mounted, "boot this PC in UEFI mode with efivarfs mounted");
    Ok(Box::new(Efivars(PathBuf::from(ROOT))))
}

#[cfg(windows)]
fn platform() -> Result<Box<dyn Variables>> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::{io, ptr};
    use windows_sys::Win32::{
        Foundation::{ERROR_ENVVAR_NOT_FOUND, GetLastError, SetLastError},
        Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            SE_PRIVILEGE_ENABLED, SE_SYSTEM_ENVIRONMENT_NAME, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::{
            Threading::{GetCurrentProcess, OpenProcessToken},
            WindowsProgramming::{
                GetFirmwareEnvironmentVariableExW, SetFirmwareEnvironmentVariableExW,
            },
        },
    };

    struct EfiVariables;
    const GLOBAL: windows_sys::core::PCWSTR =
        windows_sys::core::w!("{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}");

    impl Variables for EfiVariables {
        fn read(&self, name: &str) -> Result<Option<Variable>> {
            let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
            let mut bytes = vec![0u8; 65536];
            let mut attributes = 0;
            // SAFETY: the names are NUL-terminated and all output buffers are writable.
            let count = unsafe {
                GetFirmwareEnvironmentVariableExW(
                    wide.as_ptr(),
                    GLOBAL,
                    bytes.as_mut_ptr().cast(),
                    bytes.len() as u32,
                    &mut attributes,
                )
            };
            if count == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_ENVVAR_NOT_FOUND as i32) {
                    return Ok(None);
                }
                return Err(error).with_context(|| format!("cannot read UEFI variable {name}"));
            }
            bytes.truncate(count as usize);
            Ok(Some(Variable { attributes, bytes }))
        }

        fn write(&self, name: &str, value: &Variable) -> Result<()> {
            let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
            let data = if value.bytes.is_empty() {
                ptr::null()
            } else {
                value.bytes.as_ptr().cast()
            };
            // SAFETY: the names are NUL-terminated and the data is live for the call.
            if unsafe {
                SetFirmwareEnvironmentVariableExW(
                    wide.as_ptr(),
                    GLOBAL,
                    data,
                    u32::try_from(value.bytes.len())?,
                    value.attributes,
                )
            } == 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("cannot set UEFI variable {name}"));
            }
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<()> {
            self.write(
                name,
                &Variable {
                    attributes: 0,
                    bytes: Vec::new(),
                },
            )
        }
    }

    let mut token = ptr::null_mut();
    // SAFETY: the output points to a writable handle; the process handle is a Windows pseudo-handle.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error())
            .context("cannot open the process token for UEFI access");
    }
    // SAFETY: OpenProcessToken succeeded and transferred an owned handle.
    let _owned_token = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
    let mut luid = Default::default();
    // SAFETY: the name is static and terminated, and the output is writable.
    if unsafe { LookupPrivilegeValueW(ptr::null(), SE_SYSTEM_ENVIRONMENT_NAME, &mut luid) } == 0 {
        return Err(io::Error::last_os_error()).context("cannot look up the UEFI access privilege");
    }
    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: the token is live, and the input describes one initialized privilege.
    let (success, error) = unsafe {
        SetLastError(0);
        let result =
            AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut());
        (result, GetLastError())
    };
    if success == 0 || error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32))
            .context("cannot enable UEFI access; run from an administrator terminal");
    }
    Ok(Box::new(EfiVariables))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform() -> Result<Box<dyn Variables>> {
    anyhow::bail!("run install-efi in Windows or Linux on the UEFI PC that will boot Stela")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap};

    #[derive(Default)]
    struct Fake {
        values: RefCell<BTreeMap<String, Variable>>,
        reject_order: bool,
    }

    impl Variables for Fake {
        fn read(&self, name: &str) -> Result<Option<Variable>> {
            Ok(self.values.borrow().get(name).cloned())
        }

        fn write(&self, name: &str, value: &Variable) -> Result<()> {
            ensure!(
                name != ORDER || !self.reject_order,
                "firmware refused BootOrder"
            );
            self.values.borrow_mut().insert(name.into(), value.clone());
            Ok(())
        }

        fn remove(&self, name: &str) -> Result<()> {
            self.values.borrow_mut().remove(name);
            Ok(())
        }
    }

    fn esp() -> BootPartition {
        BootPartition {
            number: 5,
            guid: Guid::from_entropy([5; 16]),
            kind: Guid::ESP,
            offset: 8192,
            bytes: 629145600,
            sector: 4096,
        }
    }

    fn firmware() -> Fake {
        let fake = Fake::default();
        for (name, bytes) in [
            (ORDER, vec![4, 0, 0, 0]),
            ("BootNext", vec![4, 0]),
            ("Boot0001", vec![1]),
        ] {
            fake.write(
                name,
                &Variable {
                    attributes: 7,
                    bytes,
                },
            )
            .unwrap();
        }
        fake
    }

    #[test]
    fn reuses_a_manually_named_entry_and_preserves_the_existing_order() {
        let fake = firmware();
        assert_eq!(register(&fake, &esp()).unwrap().0, 2);
        assert_eq!(
            order(fake.read(ORDER).unwrap().as_ref()).unwrap(),
            [4, 0, 2]
        );
        assert_eq!(fake.read("BootNext").unwrap().unwrap().bytes, [4, 0]);
        let mut installed = fake.read("Boot0002").unwrap().unwrap();
        let manual_label: Vec<_> = "Stela (Internal)"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        installed
            .bytes
            .splice(6..6 + 2 * (LABEL.len() + 1), manual_label);
        fake.write("Boot0002", &installed).unwrap();
        assert_eq!(
            register(&fake, &esp()).unwrap(),
            (2, "Stela (Internal)".into())
        );
        assert_eq!(
            order(fake.read(ORDER).unwrap().as_ref()).unwrap(),
            [4, 0, 2]
        );
        let entry = LoadOption::parse(&installed.bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(entry.device_path[8..16].try_into().unwrap()),
            2
        );
        assert_eq!(&entry.device_path[24..40], &esp().guid.0);
    }

    #[test]
    fn a_failed_order_write_removes_only_the_new_orphan() {
        let mut fake = firmware();
        fake.reject_order = true;
        assert!(register(&fake, &esp()).is_err());
        assert_eq!(order(fake.read(ORDER).unwrap().as_ref()).unwrap(), [4, 0]);
        assert!(fake.read("Boot0002").unwrap().is_none());
        assert!(fake.read("Boot0001").unwrap().is_some());
    }
}
