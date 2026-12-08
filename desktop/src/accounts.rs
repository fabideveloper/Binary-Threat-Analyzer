use std::ffi::c_void;
use std::ptr::{null, null_mut};

use serde::Serialize;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    FILTER_NORMAL_ACCOUNT, LG_INCLUDE_INDIRECT, LOCALGROUP_INFO_1, LOCALGROUP_MEMBERS_INFO_3, LOCALGROUP_USERS_INFO_0,
    MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupEnum, NetLocalGroupGetMembers, NetUserEnum, NetUserGetLocalGroups,
    UF_ACCOUNTDISABLE, USER_INFO_2, USER_PRIV_ADMIN, USER_PRIV_GUEST,
};

use crate::util::{account_sid, from_wide, wide};

const ADMINISTRATORS: &str = "S-1-5-32-544";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    name: String,
    full_name: String,
    r#type: &'static str,
    enabled: bool,
    builtin: bool,
    you: bool,
    sid: String,
    groups: Vec<String>,
    last_logon: u32,
    password_age: u32,
    note: String,
}

#[derive(Serialize)]
pub struct Group {
    name: String,
    sid: String,
    desc: String,
    members: Vec<String>,
    admin: bool,
}

#[derive(Serialize)]
pub struct ServiceAccount {
    name: &'static str,
    sid: &'static str,
    desc: &'static str,
}

#[derive(Serialize)]
pub struct Accounts {
    users: Vec<User>,
    groups: Vec<Group>,
    service: Vec<ServiceAccount>,
}

/// Calls a NetApi enumerator and copies its buffer out as a slice of `T`.
fn net_list<T, R>(call: impl FnOnce(*mut *mut u8, *mut u32, *mut u32) -> u32, map: impl Fn(&T) -> R) -> Vec<R> {
    let mut buf: *mut u8 = null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    let status = call(&mut buf, &mut read, &mut total);
    if buf.is_null() {
        return Vec::new();
    }
    let out = if status == 0 || status == 234 {
        unsafe { std::slice::from_raw_parts(buf as *const T, read as usize) }.iter().map(map).collect()
    } else {
        Vec::new()
    };
    unsafe { NetApiBufferFree(buf as *const c_void) };
    out
}

fn local_name(member: &str, computer: &str) -> String {
    match member.split_once('\\') {
        Some((domain, name)) if domain.eq_ignore_ascii_case(computer) => name.to_owned(),
        _ => member.to_owned(),
    }
}

#[tauri::command]
pub async fn list_accounts() -> Accounts {
    let me = std::env::var("USERNAME").unwrap_or_default();
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();

    let mut resume = 0u32;
    let raw_users = net_list::<USER_INFO_2, _>(
        |buf, read, total| unsafe { NetUserEnum(null(), 2, FILTER_NORMAL_ACCOUNT, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
        |u| unsafe { (from_wide(u.usri2_name), from_wide(u.usri2_full_name), from_wide(u.usri2_comment), u.usri2_priv, u.usri2_flags, u.usri2_last_logon, u.usri2_password_age) },
    );
    let users = raw_users
        .into_iter()
        .map(|(name, full_name, comment, privilege, flags, last_logon, password_age)| {
            let wname = wide(&name);
            let groups = net_list::<LOCALGROUP_USERS_INFO_0, _>(
                |buf, read, total| unsafe { NetUserGetLocalGroups(null(), wname.as_ptr(), 0, LG_INCLUDE_INDIRECT, buf, MAX_PREFERRED_LENGTH, read, total) },
                |g| unsafe { from_wide(g.lgrui0_name) },
            );
            let sid = account_sid(&name);
            let rid: u32 = sid.rsplit('-').next().and_then(|r| r.parse().ok()).unwrap_or(1000);
            User {
                r#type: match privilege {
                    USER_PRIV_ADMIN => "Administrator",
                    USER_PRIV_GUEST => "Guest",
                    _ => "Standard user",
                },
                enabled: flags & UF_ACCOUNTDISABLE == 0,
                builtin: rid < 1000,
                you: name.eq_ignore_ascii_case(&me),
                note: comment,
                full_name,
                sid,
                groups,
                last_logon,
                password_age,
                name,
            }
        })
        .collect();

    let mut resume = 0usize;
    let raw_groups = net_list::<LOCALGROUP_INFO_1, _>(
        |buf, read, total| unsafe { NetLocalGroupEnum(null(), 1, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
        |g| unsafe { (from_wide(g.lgrpi1_name), from_wide(g.lgrpi1_comment)) },
    );
    let groups = raw_groups
        .into_iter()
        .map(|(name, desc)| {
            let wname = wide(&name);
            let mut resume = 0usize;
            let members = net_list::<LOCALGROUP_MEMBERS_INFO_3, _>(
                |buf, read, total| unsafe { NetLocalGroupGetMembers(null(), wname.as_ptr(), 3, buf, MAX_PREFERRED_LENGTH, read, total, &mut resume) },
                |m| local_name(&unsafe { from_wide(m.lgrmi3_domainandname) }, &computer),
            );
            let sid = account_sid(&name);
            Group { admin: sid == ADMINISTRATORS, sid, name, desc, members }
        })
        .collect();

    Accounts {
        users,
        groups,
        service: vec![
            ServiceAccount { name: "SYSTEM", sid: "S-1-5-18", desc: "Windows itself. Has full control of this PC." },
            ServiceAccount { name: "LOCAL SERVICE", sid: "S-1-5-19", desc: "Limited account for services that only need this PC." },
            ServiceAccount { name: "NETWORK SERVICE", sid: "S-1-5-20", desc: "Limited account for services that talk to the network as this PC." },
        ],
    }
}
