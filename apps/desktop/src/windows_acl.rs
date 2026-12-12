//! Windows ACL hardening for the per-application vault directory.
//!
//! The directory receives a protected DACL granting full access only to the
//! current process user, Local System, and local Administrators. The user ACE
//! is inherited by files and child directories so atomic staging files and
//! the vault itself retain the same access policy.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const OBJECT_INHERIT_ACE: u8 = 0x01;
const CONTAINER_INHERIT_ACE: u8 = 0x02;
const INHERITED_ACE: u8 = 0x10;
const SE_DACL_PROTECTED: u16 = 0x1000;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this handle is returned by OpenProcessToken and owned here.
        unsafe { CloseHandle(self.0) };
    }
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the allocation is returned by a Win32 API documented to
            // use LocalFree for release.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn current_user_sid_string() -> io::Result<String> {
    // SAFETY: OpenProcessToken writes a valid token handle on success.
    let mut token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token = OwnedHandle(token);

    let mut required = 0u32;
    // SAFETY: the null buffer/zero length is the documented size query.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut required);
    }
    if required == 0 {
        return Err(io::Error::last_os_error());
    }

    // Vec<usize> provides alignment suitable for TOKEN_USER and its SID pointer.
    let words = (required as usize).div_ceil(size_of::<usize>());
    let mut storage = vec![0usize; words];
    // SAFETY: storage is sufficiently sized and aligned for TOKEN_USER.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: GetTokenInformation populated a TOKEN_USER structure in storage.
    let token_user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_string = ptr::null_mut();
    // SAFETY: token_user.User.Sid is valid for the lifetime of storage.
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _sid_string = LocalAllocation(sid_string.cast());

    // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
    let mut length = 0usize;
    unsafe {
        while *sid_string.add(length) != 0 {
            length += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
            sid_string, length,
        )))
    }
}

fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn security_descriptor(sddl: &str) -> io::Result<LocalAllocation> {
    let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: wide is NUL-terminated and descriptor is a valid out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor.cast()))
}

fn apply_vault_dacl(path: &Path, user_sid: &str, inheritance: &str) -> io::Result<()> {
    // OICI ensures the same policy reaches the vault file and future staging
    // files. The protected DACL prevents broader inherited parent permissions.
    let sddl = format!(
        "D:P(A;{inheritance};FA;;;{user_sid})(A;{inheritance};FA;;;SY)(A;{inheritance};FA;;;BA)"
    );
    let descriptor = security_descriptor(&sddl)?;
    let mut dacl = ptr::null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: descriptor is a valid self-relative security descriptor.
    if unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vault directory security descriptor has no DACL",
        ));
    }

    let path = wide_path(path);
    // SAFETY: path and descriptor-backed DACL remain alive for the call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            path.as_ptr() as *mut u16,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

fn verify_vault_dacl(
    path: &Path,
    user_sid: &str,
    inheritance_flags: u8,
    protected: bool,
) -> io::Result<()> {
    let path = wide_path(path);
    let mut dacl = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: output pointers are valid; the API allocates descriptor memory.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = LocalAllocation(descriptor.cast());

    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: descriptor was returned by GetNamedSecurityInfoW.
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 || dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault object DACL is missing",
        ));
    }

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: descriptor is valid and both output pointers are writable.
    if unsafe {
        windows_sys::Win32::Security::GetSecurityDescriptorControl(
            descriptor,
            &mut control,
            &mut revision,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if (control & SE_DACL_PROTECTED != 0) != protected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault object DACL protection does not match the required policy",
        ));
    }

    // Read back and validate the actual ACEs stored by Windows. Any extra ACE,
    // broad principal, deny ACE, or unexpected rights/inheritance fails closed.
    let mut acl_info = windows_sys::Win32::Security::ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        windows_sys::Win32::Security::GetAclInformation(
            dacl,
            (&mut acl_info as *mut windows_sys::Win32::Security::ACL_SIZE_INFORMATION)
                .cast::<c_void>(),
            size_of::<windows_sys::Win32::Security::ACL_SIZE_INFORMATION>() as u32,
            windows_sys::Win32::Security::AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if acl_info.AceCount != 3 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "vault object DACL has {} ACEs; expected exactly 3",
                acl_info.AceCount
            ),
        ));
    }

    let mut principals = Vec::with_capacity(3);
    for index in 0..acl_info.AceCount {
        let mut ace = ptr::null_mut();
        if unsafe { windows_sys::Win32::Security::GetAce(dacl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // ACCESS_ALLOWED_ACE begins with ACE_HEADER, then mask, then SID bytes.
        let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags != inheritance_flags {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault object DACL contains an unexpected ACE type or inheritance policy",
            ));
        }
        let allowed = ace.cast::<windows_sys::Win32::Security::ACCESS_ALLOWED_ACE>();
        if unsafe { (*allowed).Mask } != FILE_ALL_ACCESS {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault object DACL contains an unexpected access mask",
            ));
        }
        let sid = unsafe { ptr::addr_of!((*allowed).SidStart).cast_mut().cast() };
        let mut sid_string = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _sid_string = LocalAllocation(sid_string.cast());
        let mut length = 0usize;
        let value = unsafe {
            while *sid_string.add(length) != 0 {
                length += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(sid_string, length))
        };
        principals.push(value);
    }
    principals.sort_unstable();
    let mut expected = [
        user_sid.to_owned(),
        "S-1-5-18".into(),
        "S-1-5-32-544".into(),
    ];
    expected.sort_unstable();
    if principals != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault object DACL does not match the approved user/SYSTEM/Administrators policy",
        ));
    }
    Ok(())
}

pub(super) fn secure_vault_directory(path: &Path) -> io::Result<()> {
    let user_sid = current_user_sid_string()?;
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Create the vault directory with its final protected DACL from the
        // first filesystem operation, avoiding a window with inherited broad
        // permissions on a newly created application-data directory.
        let descriptor = security_descriptor(&format!(
            "D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let wide = wide_path(path);
        // SAFETY: the UTF-16 path and security descriptor outlive this call.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }

    let directory_metadata = std::fs::symlink_metadata(path)?;
    if !directory_metadata.is_dir()
        || directory_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vault application-data path must be a real directory, not a reparse point",
        ));
    }

    let inherited_flags = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    apply_vault_dacl(path, &user_sid, "OICI")?;
    verify_vault_dacl(path, &user_sid, inherited_flags, true)?;

    // Existing vault files may carry explicit permissions from an older
    // installation. Reset the file itself as well; newly staged replacement
    // files inherit the hardened directory DACL automatically.
    let vault_file = path.join("vault.nqpw");
    match std::fs::symlink_metadata(&vault_file) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "vault path is not a regular non-reparse file",
                ));
            }
            apply_vault_dacl(&vault_file, &user_sid, "")?;
            verify_vault_dacl(&vault_file, &user_sid, 0, true)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock")
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("nqpw-{label}-{}-{unique}", std::process::id()));
            std::fs::create_dir(&path).expect("create isolated test directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn windows_vault_storage_preserves_restricted_acl_across_create_and_replace() {
        let root = TestDirectory::new("acl-storage");
        let directory = root.path().join("vault-data");
        secure_vault_directory(&directory).expect("create protected vault directory");

        let user_sid = current_user_sid_string().expect("read current user SID");
        verify_vault_dacl(
            &directory,
            &user_sid,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            true,
        )
        .expect("new vault directory has exactly the protected user/SYSTEM/Administrators DACL");

        let path = directory.join("vault.nqpw");
        let first = nexus_q_password_core::seal_payload(
            b"test master password",
            b"initial encrypted vault payload",
        )
        .expect("seal initial fixture");
        nexus_q_password_core::create_envelope(&path, &first)
            .expect("publish initial vault with Windows no-replace write-through");
        verify_vault_dacl(&path, &user_sid, INHERITED_ACE, false)
            .expect("initial vault inherits the restricted directory DACL");

        let replacement = nexus_q_password_core::seal_payload(
            b"test master password",
            b"replacement encrypted vault payload",
        )
        .expect("seal replacement fixture");
        nexus_q_password_core::save_envelope(&path, &replacement)
            .expect("replace vault with Windows write-through publication");
        assert_eq!(
            nexus_q_password_core::load_envelope(&path).expect("read replaced vault"),
            replacement
        );
        verify_vault_dacl(&path, &user_sid, INHERITED_ACE, false)
            .expect("replacement staging file inherits the restricted directory DACL");
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("list vault directory")
                .count(),
            1,
            "successful replacement must not leave a staging file behind"
        );

        secure_vault_directory(&directory)
            .expect("re-validate directory and harden an existing vault file");
        verify_vault_dacl(&path, &user_sid, 0, true)
            .expect("existing vault file receives its own protected DACL");
    }

    #[test]
    fn vault_directory_rejects_a_regular_file_path() {
        let root = TestDirectory::new("acl-invalid-directory");
        let path = root.path().join("not-a-directory");
        std::fs::write(&path, b"not a directory").expect("create regular file");
        assert!(
            secure_vault_directory(&path).is_err(),
            "a regular file must not be accepted as the vault directory"
        );
        assert_eq!(
            std::fs::read(&path).expect("preserve original file"),
            b"not a directory"
        );
    }

    #[test]
    fn vault_path_rejects_a_directory_instead_of_a_regular_file() {
        let root = TestDirectory::new("acl-invalid-vault");
        let directory = root.path().join("vault-data");
        secure_vault_directory(&directory).expect("create protected vault directory");
        std::fs::create_dir(directory.join("vault.nqpw")).expect("create invalid vault directory");

        assert!(
            secure_vault_directory(&directory).is_err(),
            "a directory at the vault filename must fail closed"
        );
    }
}
