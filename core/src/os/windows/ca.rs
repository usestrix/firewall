use super::*;
use crate::mitm::{CertificateAuthority, COMMON_NAME, ORGANIZATION};
use rama::tls::boring::core::nid::Nid;
use rama::tls::boring::core::x509::X509;
use rcgen::SigningKey;
use schannel::cert_context::CertContext;
use schannel::cert_store::{CertAdd, CertStore};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;
use windows::Win32::Foundation::{CloseHandle, GENERIC_WRITE};
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_MODE,
};
use windows_registry::Type;

/// SYSTEM and admins write, users only read, so no one else can plant a CA for node.
const DATA_DIR_ACL: &str = concat!(
    "O:BA",               // owner: Administrators
    "D:P",                // protected: ignore ProgramData's rules, which let any user create files
    "(A;OICI;FA;;;SY)",   // allow SYSTEM full control, inherited by files (OI) and subfolders (CI)
    "(A;OICI;FA;;;BA)",   // allow Administrators full control
    "(A;OICI;FRFX;;;BU)", // allow Users read and execute only
);

const HIDDEN_ACL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// 1970 in FILETIME, which counts 100 ns from 1601.
const FILETIME_UNIX_EPOCH: u128 = 116_444_736_000_000_000;

/// Trusted machine-wide so restarts keep it; replaced if the hosts change.
pub fn load_or_create_ca(
    hosts: &[&str],
    signer: &dyn SigningKey,
) -> Result<CertificateAuthority, BoxError> {
    let stored = read_registry_string(REGISTRY_KEY, "ca")?;
    let ca = match stored.and_then(|blob| CertificateAuthority::from_blob(&blob, hosts, signer)) {
        Some(ca) => ca,
        None => {
            warn!(?hosts, "minting a new CA");
            let ca = CertificateAuthority::generate(hosts, signer)?;
            LOCAL_MACHINE.create(REGISTRY_KEY)?.set_string("ca", ca.to_blob(hosts))?;
            // Windows discards CRLs it cached before now, in case an old CA's is cached at our URL.
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() / 100
                + FILETIME_UNIX_EPOCH;
            let chain = r"SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CertDllCreateCertificateChainEngine\Config";
            let resync = (now as u64).to_le_bytes();
            LOCAL_MACHINE.create(chain)?.set_bytes(
                "ChainCacheResyncFiletime",
                Type::Bytes,
                &resync,
            )?;
            ca
        }
    };
    // Idempotent, and the registry value can outlive the certificate.
    let der = ca.crt.to_der()?;
    let mut store = CertStore::open_local_machine("Root")?;
    store.add_cert(&CertContext::new(&der)?, CertAdd::ReplaceExisting)?;
    remove_our_cas_except(Some(&der))?;
    // For clients that read no trust store; screening still works for the rest if this fails.
    let exported = secure_data_dir().and_then(|dir| std::fs::write(dir.join("ca.pem"), &ca.pem));
    if let Err(error) = exported {
        warn!(%error, "could not export the CA");
    }
    Ok(ca)
}

/// Created on first use with its ACL, which is reset every time. One a user made first, or a link,
/// is replaced: its owner could grant itself access again, and a link would redirect our writes.
pub(super) fn secure_data_dir() -> io::Result<PathBuf> {
    let dir = data_dir();
    let exists = match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::remove_dir(&dir)?;
            false
        }
        Ok(_) if !owned_by_admins(&dir)? => {
            warn!(dir = %dir.display(), "replacing a data folder not created by an admin");
            std::fs::remove_dir_all(&dir)?;
            false
        }
        Ok(_) => true,
        Err(_) => false,
    };
    let info = OWNER_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    let path = HSTRING::from(dir.as_path());
    let acl = security_descriptor(DATA_DIR_ACL)?;
    if exists {
        unsafe { SetFileSecurityW(&path, info, PSECURITY_DESCRIPTOR(acl.0)).ok()? };
    } else {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: acl.0,
            bInheritHandle: false.into(),
        };
        // Never inherits ProgramData's ACL, which lets users add files; fails if it was recreated.
        unsafe { CreateDirectoryW(&path, Some(&attributes))? };
    }
    Ok(dir)
}

/// Leaves `file` to SYSTEM and admins, and owned by admins, as an owner can read it back.
pub(super) fn hide_from_users(file: &Path) -> io::Result<()> {
    let acl = security_descriptor(HIDDEN_ACL)?;
    let info = OWNER_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    unsafe { SetFileSecurityW(&HSTRING::from(file), info, PSECURITY_DESCRIPTOR(acl.0)).ok()? };
    Ok(())
}

/// Hidden from the start, so no user holds a handle opened while it was readable.
pub(super) fn create_hidden(file: &Path) -> io::Result<()> {
    let acl = security_descriptor(HIDDEN_ACL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: acl.0,
        bInheritHandle: false.into(),
    };
    let (path, share) = (HSTRING::from(file), FILE_SHARE_MODE(0));
    let created = unsafe {
        CreateFileW(
            &path,
            GENERIC_WRITE.0,
            share,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )?
    };
    unsafe { CloseHandle(created)? };
    Ok(())
}

/// By SYSTEM or the Administrators group, as what an elevated process creates is.
fn owned_by_admins(path: &Path) -> windows::core::Result<bool> {
    let (mut owner, mut descriptor) = (PSID::default(), PSECURITY_DESCRIPTOR::default());
    unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(path),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut descriptor,
        )
        .ok()?
    };
    let admins = [WinBuiltinAdministratorsSid, WinLocalSystemSid];
    let owned = admins.into_iter().any(|sid| unsafe { IsWellKnownSid(owner, sid) }.as_bool());
    // `owner` points into the descriptor, so it is freed last.
    unsafe { LocalFree(Some(HLOCAL(descriptor.0))) };
    Ok(owned)
}

/// Drops every CA of ours from LocalMachine\Root but `keep`.
pub(super) fn remove_our_cas_except(keep: Option<&[u8]>) -> Result<(), BoxError> {
    for cert in CertStore::open_local_machine("Root")?.certs() {
        if keep != Some(cert.to_der()) && is_our_ca(cert.to_der()) {
            cert.delete()?;
        }
    }
    Ok(())
}

fn is_our_ca(der: &[u8]) -> bool {
    let Ok(crt) = X509::from_der(der) else {
        return false;
    };
    let name = |nid| {
        let entry = crt.subject_name().entries_by_nid(nid).next()?;
        Some(entry.data().as_utf8().ok()?.to_string())
    };
    name(Nid::COMMONNAME).as_deref() == Some(COMMON_NAME)
        && name(Nid::ORGANIZATIONNAME).as_deref() == Some(ORGANIZATION)
}
