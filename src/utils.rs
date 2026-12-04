use crate::formatters::ldap_types::{
    Ace, Acl, SecurityDescriptor, Sid,
    ACE_TYPE_ACCESS_ALLOWED, ACE_TYPE_ACCESS_ALLOWED_OBJECT,
    ACE_TYPE_ACCESS_DENIED, ACE_TYPE_ACCESS_DENIED_OBJECT,
};
use crate::formatters::access_control;

/// Add an ACE granting `access_mask` to `user_sid` on `sd`'s DACL.
/// Returns true if a new ACE was actually added.
pub fn add_right(
    sd: &mut SecurityDescriptor,
    user_sid: &Sid,
    access_mask: u32,
    object_type: Option<uuid::Uuid>,
) -> bool {
    let dacl = sd.dacl.get_or_insert_with(|| Acl {
        revision: 4,
        aces: Vec::new(),
    });

    let ace_type = if object_type.is_some() {
        ACE_TYPE_ACCESS_ALLOWED_OBJECT
    } else {
        ACE_TYPE_ACCESS_ALLOWED
    };
    let ace_flags = access_control::AceFlags::CONTAINER_INHERIT.bits()
        | access_control::AceFlags::OBJECT_INHERIT.bits();

    // Check if right already exists (must match both mask AND flags)
    for ace in &dacl.aces {
        if ace.sid == *user_sid
            && ace.ace_flags & ace_flags == ace_flags
            && ace.mask & access_mask == access_mask
        {
            return false;
        }
    }

    // Remove conflicting deny ACEs
    let denied_type = if object_type.is_some() {
        ACE_TYPE_ACCESS_DENIED_OBJECT
    } else {
        ACE_TYPE_ACCESS_DENIED
    };
    dacl.aces.retain(|ace| {
        !(ace.sid == *user_sid && ace.ace_type == denied_type && ace.mask & access_mask != 0)
    });

    dacl.aces.push(Ace {
        ace_type,
        ace_flags,
        mask: access_mask,
        object_type,
        inherited_object_type: None,
        sid: user_sid.clone(),
        trailing: Vec::new(),
    });

    true
}

/// Remove ACEs granting `access_mask` to `user_sid` from `sd`'s DACL.
/// Returns true if any ACE was modified or removed.
pub fn del_right(
    sd: &mut SecurityDescriptor,
    user_sid: &Sid,
    access_mask: u32,
    object_type: Option<uuid::Uuid>,
) -> bool {
    let dacl = match sd.dacl.as_mut() {
        Some(d) => d,
        None => return false,
    };

    let allowed_type = if object_type.is_some() {
        ACE_TYPE_ACCESS_ALLOWED_OBJECT
    } else {
        ACE_TYPE_ACCESS_ALLOWED
    };

    let mut removed = false;
    dacl.aces.retain_mut(|ace| {
        if ace.sid == *user_sid && ace.ace_type == allowed_type && ace.mask & access_mask != 0 {
            ace.mask &= !access_mask;
            removed = true;
            ace.mask != 0 // keep if mask still has bits
        } else {
            true
        }
    });

    removed
}
