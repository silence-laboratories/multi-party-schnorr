// Copyright (c) Silence Laboratories Pte. Ltd. All Rights Reserved.
// This software is licensed under the Silence Laboratories License Agreement.

use alloc::vec::Vec;

mod types;

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
/// Messages used in the signing protocol
pub mod messages;

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
mod shared_rounds;

#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
pub use shared_rounds::*;

#[cfg(feature = "taproot")]
/// Taproot signing protocol
pub mod taproot;

#[cfg(feature = "eddsa")]
/// EdDSA signing protocol using Curve25519
pub mod eddsa;

#[cfg(feature = "redpallas")]
/// RedDSA signing protocol using RedPallas (compatible with Zcash reddsa)
pub mod reddsa;

pub use types::*;

use crate::common::utils::{BaseMessage, SessionId};

pub(crate) fn validate_input_messages<M: BaseMessage>(
    mut msgs: Vec<M>,
    party_id_list: &[u8],
) -> Result<Vec<M>, SignError> {
    if msgs.len() != party_id_list.len() {
        return Err(SignError::InvalidMsgCount);
    }

    let mut party_ids = msgs.iter().map(|msg| msg.party_id()).collect::<Vec<_>>();
    party_ids.sort_unstable();
    party_ids.dedup();

    if party_ids.len() != party_id_list.len() {
        return Err(SignError::DuplicatePartyId);
    }

    for pid in party_id_list {
        if !party_ids.contains(pid) {
            return Err(SignError::InvalidMsgPartyId);
        }
    }

    msgs.sort_by_key(BaseMessage::party_id);

    Ok(msgs)
}

/// Reject any message whose session id differs from the receiver's final session id.
///
/// Round 2 messages are additionally bound through the DLog proof; round 3 partial
/// signatures are bound to nothing else, so a stale or foreign `s_j` is rejected here and
/// the offending sender is named.
#[cfg(any(feature = "taproot", feature = "eddsa", feature = "redpallas"))]
pub(crate) fn check_session_ids<'a>(
    items: impl IntoIterator<Item = (u8, &'a SessionId)>,
    expected: &SessionId,
) -> Result<(), SignError> {
    for (from_party, session_id) in items {
        if session_id != expected {
            return Err(SignError::InvalidSessionId(from_party));
        }
    }
    Ok(())
}
