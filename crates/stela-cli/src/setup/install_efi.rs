//! Deploy an existing Stela installation's boot files to a shared ESP.
use super::{
    CHOICES_PATH, CHOOSER_SECONDS, boot_entry,
    bundle::sha256_file,
    doctor,
    host::{FileSystem, Host, PartitionInfo},
    join_slashed, locate_esp, medium, mount_for_run, wifi,
};
use crate::efi;
use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use stela_boot_core::options::{self, System};
use stela_formats::{
    apfs::{self, Container},
    payload::gpt::{Guid, Role},
    preboot,
};
use stela_loader::{
    host_firmware::{self, bundle as firmware_bundle},
    mount_interface::{self, Choice, ChoiceKind, Choices},
};
use stela_runtime::pc::storage::Target;

const RECORD: &str = "EFI/stela/install-efi.json";
const DISK: &str = "EFI/stela/disk.cfg";

#[derive(Debug)]
pub(super) struct Destination {
    pub(super) esp: Guid,
    pub(super) target: Guid,
}

pub(super) fn guid(text: &str) -> Result<Guid, String> {
    let bare = text
        .strip_prefix('{')
        .and_then(|text| text.strip_suffix('}'))
        .unwrap_or(text);
    Guid::parse(bare)
        .filter(|guid| !guid.is_zero())
        .ok_or_else(|| "expected a GPT partition GUID".into())
}

fn partition(host: &dyn Host, wanted: Guid, role: Role) -> Result<PartitionInfo> {
    let kind = role.type_guid();
    let mut found = None;
    for disk in host.disks()? {
        for listed in disk.partitions {
            if !(role == Role::Esp && listed.content == "EFI"
                || guid(&listed.content).ok() == Some(kind))
            {
                continue;
            }
            let info = host.partition(&listed.identifier)?;
            if guid(&info.guid).ok() == Some(wanted) {
                ensure!(found.is_none(), "several partitions have GPT GUID {wanted}");
                found = Some(info);
            }
        }
    }
    let found =
        found.with_context(|| format!("no {} partition with GPT GUID {wanted}", role.name()))?;
    let layout = host.boot_partition(&found.identifier)?;
    ensure!(
        layout.kind == kind && layout.guid == wanted,
        "{} no longer matches the selected GPT partition",
        found.identifier
    );
    Ok(found)
}

fn verify_preboot(host: &dyn Host, partition: &PartitionInfo) -> Result<()> {
    let mut disk = doctor::Partition::new(host, &partition.identifier, partition.bytes);
    let containers = apfs::container_partitions(&mut disk)
        .with_context(|| format!("cannot read APFS containers on {}", partition.identifier))?;
    let mut failure = None;
    for (offset, _) in containers {
        let result = Container::open(&mut disk, offset)
            .map_err(anyhow::Error::from)
            .and_then(|mut container| {
                preboot::candidates(&mut container)
                    .map(|_| ())
                    .map_err(Into::into)
            });
        match result {
            Ok(()) => return Ok(()),
            Err(error) => failure = Some(error),
        }
    }
    match failure {
        Some(error) => {
            Err(error).with_context(|| format!("no bootable Preboot on {}", partition.identifier))
        }
        None => bail!("no APFS system container on {}", partition.identifier),
    }
}

fn optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn source_choice(source: &Path, target: &Target) -> Result<(Choice, System, Option<String>)> {
    let choices = match optional(&source.join(CHOICES_PATH))? {
        Some(bytes) => Choices::parse(std::str::from_utf8(&bytes)?)?.entries,
        None => vec![Choice {
            name: "macOS".into(),
            options: fs::read_to_string(source.join(efi::OPTIONS))?.trim().into(),
        }],
    };
    let chosen = optional(&source.join(DISK))?
        .map(String::from_utf8)
        .transpose()?;
    for choice in choices
        .into_iter()
        .filter(|choice| choice.kind() == ChoiceKind::Mac)
    {
        let takes_disk = choice
            .options
            .split_ascii_whitespace()
            .any(|word| word == mount_interface::CHOSEN_DISK);
        let disk = if takes_disk {
            let Some(record) = chosen
                .as_deref()
                .map(str::trim)
                .filter(|record| record.parse::<Target>().as_ref() == Ok(target))
            else {
                continue;
            };
            Some(record)
        } else {
            None
        };
        let resolved = mount_interface::with_disk(&choice.options, disk)
            .context("missing source disk selection")?;
        let options = System::parse(&resolved).map_err(|why| anyhow!("{why}"))?;
        if options.preboot.as_ref() == Some(target)
            && options.storage.as_ref() == Some(target)
            && options.install.is_none()
            && !options.restore
            && !options.upgrade
            && options.recovery.is_none()
            && options.bundle_directory.is_none()
        {
            return Ok((choice, options, disk.map(str::to_owned)));
        }
    }
    bail!(
        "the source stick has no macOS choice for partition {}; boot that installation from the stick first",
        target.partition
    )
}

enum Contents {
    Generated(Vec<u8>),
    Resource(PathBuf),
}

struct Asset {
    relative: String,
    contents: Contents,
    length: u64,
    sha256: String,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Asset {
    fn generated(relative: &str, bytes: Vec<u8>) -> Self {
        Self {
            relative: relative.into(),
            length: bytes.len() as u64,
            sha256: sha(&bytes),
            contents: Contents::Generated(bytes),
        }
    }

    fn resource(
        root: &Path,
        directory: &str,
        name: &str,
        length: usize,
        digest: &str,
    ) -> Result<Self> {
        // The firmware manifest parsers validate the relative FAT-safe paths.
        let relative = format!("{directory}/{name}");
        let path = join_slashed(root, &relative);
        ensure!(
            fs::metadata(&path)?.len() == length as u64 && sha256_file(&path)? == digest,
            "source firmware file {} does not match its manifest",
            path.display()
        );
        Ok(Self {
            relative,
            contents: Contents::Resource(path),
            length: length as u64,
            sha256: digest.into(),
        })
    }

    /// Accept the CRLF form already written by earlier manual Windows installs.
    fn existing(&self, path: &Path) -> Result<Option<String>> {
        let file = match fs::symlink_metadata(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        };
        ensure!(file.is_file(), "{} is not a regular file", path.display());
        let actual = sha256_file(path)?;
        if actual != self.sha256 {
            let equivalent = if let Contents::Generated(bytes) = &self.contents
                && [efi::OPTIONS, CHOICES_PATH, DISK].contains(&self.relative.as_str())
            {
                fs::read_to_string(path)?
                    .lines()
                    .eq(std::str::from_utf8(bytes)?.lines())
            } else {
                false
            };
            ensure!(
                equivalent,
                "{} contains different boot files; check the existing Stela installation",
                path.display()
            );
        }
        Ok(Some(actual))
    }

    fn write(&self, path: &Path) -> Result<()> {
        let data;
        let bytes = match &self.contents {
            Contents::Generated(bytes) => bytes,
            Contents::Resource(source) => {
                data = fs::read(source)
                    .with_context(|| format!("cannot read {}", source.display()))?;
                ensure!(
                    data.len() as u64 == self.length && sha(&data) == self.sha256,
                    "{} changed after the source was checked",
                    source.display()
                );
                &data
            }
        };
        fs::create_dir_all(
            path.parent()
                .context("no parent directory for a Stela file")?,
        )?;
        efi::write_atomic(path, bytes, true)
    }
}

fn firmware(esp: &Path, data: &Path, assets: &mut Vec<Asset>) -> Result<()> {
    if let Some(raw) = optional(&esp.join(host_firmware::MANIFEST_PATH))? {
        for image in host_firmware::Manifest::parse(&raw)?.images {
            assets.push(Asset::resource(
                esp,
                host_firmware::DIRECTORY,
                image.path,
                image.length,
                image.sha256,
            )?);
        }
        assets.push(Asset::generated(host_firmware::MANIFEST_PATH, raw));
    }
    if let Some(raw) = optional(&data.join(firmware_bundle::MANIFEST))? {
        let manifest = firmware_bundle::Bundle::parse(&raw)?;
        for object in manifest.objects {
            assets.push(Asset::resource(
                data,
                firmware_bundle::DIRECTORY,
                object.path,
                object.length,
                object.sha256,
            )?);
        }
        for notice in manifest.notices {
            assets.push(Asset::resource(
                data,
                firmware_bundle::DIRECTORY,
                notice.path,
                notice.length,
                notice.sha256,
            )?);
        }
        assets.push(Asset::generated(firmware_bundle::MANIFEST, raw));
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    schema: u32,
    esp: String,
    target: String,
    loader: String,
    boot_log: String,
    files: Vec<RecordedFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RecordedFile {
    path: String,
    sha256: String,
}

pub(super) fn install(
    host: &dyn Host,
    source: &Path,
    dest: &Destination,
    dry_run: bool,
) -> Result<String> {
    let source_esp = locate_esp(host, source)?;
    let source_volume = host.volume(&source_esp)?;
    let esp = partition(host, dest.esp, Role::Esp)?;
    let region = partition(host, dest.target, Role::AppleRegion)?;
    ensure!(
        source_volume.disk.as_deref() != Some(&esp.disk)
            && source_volume.disk.as_deref() != Some(&region.disk),
        "choose an ESP and Stela installation outside the source stick"
    );
    verify_preboot(host, &region)?;

    let serial = host
        .serial(&region.disk)?
        .with_context(|| format!("cannot read the serial of {}", region.disk))?;
    let target = Target {
        serial,
        partition: dest.target,
    };
    let (choice, options, chosen) = source_choice(&source_esp, &target)?;
    if let Some(nor) = &options.nor
        && nor != &target
    {
        let state = partition(host, nor.partition, Role::MachineState)?;
        ensure!(
            host.serial(&state.disk)?.as_deref() == Some(&nor.serial)
                && source_volume.disk.as_deref() != Some(&state.disk),
            "the source choice's machine state is not on the selected PC disks"
        );
    }

    let loader_path = source_esp.join(efi::LOADER);
    let loader =
        fs::read(&loader_path).with_context(|| format!("cannot read {}", loader_path.display()))?;
    ensure!(
        mount_interface::find(&loader).is_some(),
        "{} is not a Stela loader",
        loader_path.display()
    );
    let mut assets = vec![
        Asset::generated(
            efi::OPTIONS,
            format!("{}\n", choice.options.trim()).into_bytes(),
        ),
        Asset::generated(
            CHOICES_PATH,
            Choices {
                timeout_seconds: CHOOSER_SECONDS,
                entries: vec![choice],
            }
            .encode()?
            .into_bytes(),
        ),
    ];
    if let Some(chosen) = chosen {
        assets.push(Asset::generated(DISK, format!("{chosen}\n").into_bytes()));
    }
    if options.ssid.is_some() {
        let key = options
            .wifi_key
            .as_deref()
            .unwrap_or(options::DEFAULT_WIFI_KEY);
        ensure!(
            key.eq_ignore_ascii_case(options::DEFAULT_WIFI_KEY),
            "the source choice uses a custom Wi-Fi key path"
        );
        assets.push(Asset::generated(
            wifi::KEY_PATH,
            fs::read(source_esp.join(wifi::KEY_PATH))?,
        ));
    }
    let source_data = source.join("stela/boot").is_dir().then_some(source);
    let (data, _) = medium::locate(host, &source_esp, source_data)?;
    firmware(&source_esp, &data, &mut assets)?;
    assets.push(Asset::generated(boot_entry::LOADER, loader));

    let boot_partition = host.boot_partition(&esp.identifier)?;
    ensure!(
        boot_partition.guid == dest.esp && boot_partition.kind == Guid::ESP,
        "the selected ESP changed before installation"
    );
    let firmware = (!dry_run).then(boot_entry::Firmware::open).transpose()?;
    let mount = match esp.mount {
        Some(mount) => mount,
        None => mount_for_run(host, &esp.identifier)?,
    };
    let volume = host.volume(&mount)?;
    ensure!(
        volume.filesystem == FileSystem::Fat && volume.disk.as_deref() == Some(&esp.disk),
        "{} is not the selected FAT EFI system partition",
        mount.display()
    );
    ensure!(
        host.boot_partition(&esp.identifier)? == boot_partition,
        "the selected ESP changed after mounting"
    );
    let marker = mount.join(RECORD);
    let prior = optional(&marker)?;
    let mut record = Record {
        schema: 1,
        esp: dest.esp.to_string(),
        target: dest.target.to_string(),
        loader: boot_entry::LOADER.into(),
        boot_log: efi::BOOT_LOG.into(),
        files: Vec::new(),
    };
    if let Some(prior) = &prior {
        let previous: Record =
            serde_json::from_slice(prior).context("invalid install-efi deployment record")?;
        ensure!(
            previous.schema == record.schema
                && previous.esp == record.esp
                && previous.target == record.target
                && previous.loader == record.loader,
            "{} already records a different Stela installation",
            mount.display()
        );
    }
    let mut missing = 0;
    for asset in &assets {
        let digest = match asset.existing(&join_slashed(&mount, &asset.relative))? {
            Some(digest) => digest,
            None => {
                missing += asset.length;
                asset.sha256.clone()
            }
        };
        record.files.push(RecordedFile {
            path: asset.relative.clone(),
            sha256: digest,
        });
    }
    let manifest = serde_json::to_vec_pretty(&record)?;
    let record_bytes = if prior.as_deref() == Some(manifest.as_slice()) {
        0
    } else {
        manifest.len() as u64
    };
    ensure!(
        volume.free_bytes >= missing + record_bytes,
        "{} needs {} for the Stela files and has {} free",
        mount.display(),
        super::host::bytes_text(missing + record_bytes),
        super::host::bytes_text(volume.free_bytes)
    );
    let plan = format!(
        "Stela boot for {} (partition {}) on ESP {}\n  Loader: {}\n  {} files, {} to copy\n",
        region.identifier,
        dest.target,
        dest.esp,
        boot_entry::LOADER,
        assets.len(),
        super::host::bytes_text(missing)
    );
    let Some(firmware) = firmware else {
        return Ok(format!(
            "{plan}Dry run: no files or firmware variables written.\n"
        ));
    };

    for asset in &assets {
        let path = join_slashed(&mount, &asset.relative);
        if asset.existing(&path)?.is_none() {
            asset.write(&path)?;
        }
        ensure!(
            asset.existing(&path)?.is_some(),
            "could not verify {}",
            path.display()
        );
    }
    if !mount.join(efi::BOOT_LOG).is_file() {
        // The loader can also log to the installed system's machine state.
        efi::keep_boot_log(host, &mount, 0);
    }
    if prior.as_deref() != Some(manifest.as_slice()) {
        efi::write_atomic(&marker, &manifest, prior.is_none())?;
    }
    host.flush(&mount)?;
    let entry = firmware.install(&boot_partition).context("the Stela files are installed but the UEFI entry could not be registered; rerun install-efi to retry")?;
    Ok(format!("{plan}UEFI entry: {entry}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_the_installed_choice_for_the_requested_region() -> Result<()> {
        let source = tempfile::tempdir()?;
        fs::create_dir_all(source.path().join("EFI/stela"))?;
        let partition = Guid::from_entropy([23; 16]);
        let target = Target {
            serial: "nvme-serial".into(),
            partition,
        };
        let record = format!("{}:{}", target.serial, target.partition);
        let options = "--system --storage @disk --nor @disk --preboot @disk";
        fs::write(source.path().join(DISK), format!("{record}\r\n"))?;
        fs::write(
            source.path().join(CHOICES_PATH),
            format!(
                "timeout 5\r\nmacOS\t{options}\r\nInstall macOS\t--system --storage @disk --install payload.json\r\n"
            ),
        )?;
        let (choice, selected, disk) = source_choice(source.path(), &target)?;
        assert_eq!(choice.options, options);
        assert_eq!(selected.preboot, Some(target.clone()));
        assert_eq!(disk, Some(record));
        let different = Target {
            partition: Guid::from_entropy([24; 16]),
            ..target
        };
        assert!(source_choice(source.path(), &different).is_err());
        Ok(())
    }

    #[test]
    fn adopts_matching_crlf_configuration_and_refuses_different_options() -> Result<()> {
        let dest = tempfile::tempdir()?;
        let file = dest.path().join("stela.cfg");
        let asset = Asset::generated(efi::OPTIONS, b"--system --preboot @disk\n".to_vec());
        assert!(asset.existing(&file)?.is_none());
        fs::write(&file, b"--system --preboot @disk\r\n")?;
        assert!(asset.existing(&file)?.is_some());
        fs::write(&file, b"--system --install payload.json\r\n")?;
        assert!(asset.existing(&file).is_err());
        Ok(())
    }
}
