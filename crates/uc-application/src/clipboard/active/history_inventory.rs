//! Personal v1 历史目录和逐项补全；复用已认证的拉取通道。
use std::sync::Arc;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use uc_core::clipboard::{ClipboardContentCategorySet, ClipboardEntryContentCategory};
use uc_core::ids::{DeviceId, EntryId};
use uc_core::ports::clipboard::{FindEntryIdBySnapshotHashPort, GetEntrySnapshotHashPort, ListClipboardEntriesPort};
use uc_core::ports::security::{TransferCipherError, TransferCipherPort};
use uc_core::ports::SettingsPort;
use uc_core::{MemberRepositoryPort, SnapshotHash, SystemClipboardSnapshot};

use super::transport::{ActivePullPreparationError as Error, ActivePullPreparationPort, ActivePullPreparationStop};
use crate::clipboard::sync::apply_inbound::historical_text_identity;
use crate::clipboard::sync::payload_codec::encode_snapshot_to_v3_bytes;
use crate::clipboard::sync::snapshot_from_entry::SnapshotReconstructor;

pub(crate) const PREFIX: &str = "personal-history-v1:";
pub(crate) const PAGE_SIZE: usize = 16;
pub(crate) const MAX_OFFSET: usize = 9_984;
pub(crate) const MAX_PAGE_BYTES: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
pub(crate) struct InventoryItem {
    pub(crate) content_id: String,
    pub(crate) entry_id: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct InventoryPage {
    pub(crate) version: u8,
    pub(crate) offset: usize,
    pub(crate) next_offset: Option<usize>,
    pub(crate) items: Vec<InventoryItem>,
}

pub(crate) fn valid_hash(hash: &str) -> bool {
    SnapshotHash::parse(hash).is_some_and(|parsed| parsed.to_string() == hash)
}

pub(crate) fn decode_page(bytes: &[u8], offset: usize) -> Option<InventoryPage> {
    if bytes.len() > MAX_PAGE_BYTES || offset > MAX_OFFSET || offset % PAGE_SIZE != 0 {
        return None;
    }
    let page: InventoryPage = serde_json::from_slice(bytes).ok()?;
    if page.version != 1 || page.offset != offset || page.items.len() > PAGE_SIZE
        || page.next_offset.is_some_and(|next| next != offset + PAGE_SIZE || next > MAX_OFFSET)
        || page.items.iter().any(|item| !valid_hash(&item.content_id)
            || item.entry_id.is_empty() || item.entry_id.len() > 128)
    {
        return None;
    }
    Some(page)
}

enum Request<'a> {
    List(usize),
    Item(&'a str),
}
fn parse_request(request: &str) -> Option<Request<'_>> {
    let (kind, value) = request.strip_prefix(PREFIX)?.split_once(':')?;
    match kind {
        "list" => {
            let offset: usize = value.parse().ok()?;
            (offset <= MAX_OFFSET && offset % PAGE_SIZE == 0 && offset.to_string() == value)
                .then_some(Request::List(offset))
        }
        "item" if valid_hash(value) => Some(Request::Item(value)),
        _ => None,
    }
}

pub(crate) struct HistoryPullPreparation {
    pub(crate) ordinary: Arc<dyn ActivePullPreparationPort>,
    pub(crate) list: Arc<dyn ListClipboardEntriesPort>,
    pub(crate) identity: Arc<dyn GetEntrySnapshotHashPort>,
    pub(crate) lookup: Arc<dyn FindEntryIdBySnapshotHashPort>,
    pub(crate) members: Arc<dyn MemberRepositoryPort>,
    pub(crate) reconstructor: SnapshotReconstructor,
    pub(crate) settings: Arc<dyn SettingsPort>,
    pub(crate) cipher: Arc<dyn TransferCipherPort>,
}

impl HistoryPullPreparation {
    async fn enabled(&self) -> bool {
        std::env::var("UC_PERSONAL_HISTORY_RECOVERY").as_deref() == Ok("1")
            && self.settings.load().await.is_ok_and(|s| s.sync.sync_enabled && s.sync.auto_sync_enabled)
    }
    async fn permitted(&self, peer: &DeviceId, snapshot: Option<&SystemClipboardSnapshot>) -> bool {
        if !self.enabled().await { return false; }
        let Ok(Some(member)) = self.members.get(peer).await else { return false; };
        let prefs = member.sync_preferences;
        prefs.send_enabled && prefs.send_content_types.text
            && snapshot.is_none_or(|s| ClipboardContentCategorySet::from_snapshot(s).allowed_by(&prefs.send_content_types))
    }
    async fn verified_snapshot(&self, peer: &DeviceId, entry_id: &EntryId, hash: &str)
        -> Option<SystemClipboardSnapshot>
    {
        let snapshot = self.reconstructor.reconstruct(entry_id).await.ok()?;
        let now = chrono::Utc::now().timestamp_millis();
        historical_text_identity(&snapshot, hash, now)?;
        self.permitted(peer, Some(&snapshot)).await.then_some(snapshot)
    }
    async fn encrypt(&self, bytes: &[u8], stop: &ActivePullPreparationStop) -> Result<Vec<u8>, Error> {
        stop.check()?;
        let result = self.cipher.encrypt(bytes).await.map_err(|err| match err {
            TransferCipherError::NotUnlocked => Error::NotUnlocked,
            other => Error::Internal(other.into()),
        })?;
        stop.check()?;
        Ok(result)
    }
}

#[async_trait]
impl ActivePullPreparationPort for HistoryPullPreparation {
    async fn prepare(&self, request: &str, stop: &ActivePullPreparationStop) -> Result<Vec<u8>, Error> {
        if request.starts_with(PREFIX) { return Err(Error::NotAvailable); }
        self.ordinary.prepare(request, stop).await
    }

    async fn prepare_for_peer(&self, peer: &DeviceId, request: &str, stop: &ActivePullPreparationStop)
        -> Result<Vec<u8>, Error>
    {
        if !request.starts_with(PREFIX) {
            return self.ordinary.prepare_for_peer(peer, request, stop).await;
        }
        stop.check()?;
        let parsed = parse_request(request).ok_or(Error::NotAvailable)?;
        if !self.permitted(peer, None).await { return Err(Error::NotAvailable); }
        match parsed {
            Request::List(offset) => {
                let entries = self.list.list_entries(PAGE_SIZE, offset).await.map_err(|e| Error::Internal(e.into()))?;
                let next_offset = (entries.len() == PAGE_SIZE && offset + PAGE_SIZE <= MAX_OFFSET)
                    .then_some(offset + PAGE_SIZE);
                let mut items = Vec::new();
                for entry in entries {
                    stop.check()?;
                    if entry.content_category != ClipboardEntryContentCategory::Text { continue; }
                    let Some(hash) = self.identity.get_entry_snapshot_hash(&entry.entry_id).await
                        .map_err(|e| Error::Internal(e.into()))? else { continue; };
                    if self.verified_snapshot(peer, &entry.entry_id, &hash).await.is_some() {
                        items.push(InventoryItem {content_id: hash, entry_id: entry.entry_id.to_string()});
                    }
                }
                if !self.permitted(peer, None).await { return Err(Error::NotAvailable); }
                let page = InventoryPage {version: 1, offset, next_offset, items};
                let encoded = serde_json::to_vec(&page).map_err(|e| Error::Internal(e.into()))?;
                if encoded.len() > MAX_PAGE_BYTES { return Err(Error::NotAvailable); }
                self.encrypt(&encoded, stop).await
            }
            Request::Item(hash) => {
                let id = self.lookup.find_entry_id_by_snapshot_hash(hash).await
                    .map_err(|e| Error::Internal(e.into()))?.ok_or(Error::NotAvailable)?;
                let snapshot = self.verified_snapshot(peer, &id, hash).await.ok_or(Error::NotAvailable)?;
                let (bytes, actual) = encode_snapshot_to_v3_bytes(&snapshot).map_err(|e| Error::Internal(e.into()))?;
                if actual != hash { return Err(Error::NotAvailable); }
                self.encrypt(&bytes, stop).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_namespace_and_page_bounds() {
        assert!(matches!(parse_request("personal-history-v1:list:0"), Some(Request::List(0))));
        assert!(parse_request("personal-history-v1:list:1").is_none());
        assert!(parse_request("personal-history-v1:list:10000").is_none());
        assert!(parse_request("personal-history-v1:list:00").is_none());
        assert!(parse_request("personal-history-v1:item:bad").is_none());
        let hash = format!("blake3v1:{}", "a".repeat(64));
        assert!(matches!(parse_request(&format!("{PREFIX}item:{hash}")), Some(Request::Item(_))));
        assert!(parse_request(&hash).is_none());
    }

    #[test]
    fn rejects_wrong_version_offset_hash_and_unbounded_page() {
        let mut page = InventoryPage {version: 1, offset: 0, next_offset: Some(16), items: vec![
            InventoryItem {content_id: format!("blake3v1:{}", "a".repeat(64)), entry_id:"fixture".into()}
        ]};
        let encode = |p: &InventoryPage| serde_json::to_vec(p).unwrap();
        assert!(decode_page(&encode(&page), 0).is_some());
        assert!(decode_page(&encode(&page), 16).is_none());
        page.version = 2;
        assert!(decode_page(&encode(&page), 0).is_none());
        page.version = 1;
        page.next_offset = Some(32);
        assert!(decode_page(&encode(&page), 0).is_none());
        page.next_offset = Some(16);
        page.items[0].content_id = "bad".into();
        assert!(decode_page(&encode(&page), 0).is_none());
        assert!(decode_page(&vec![0; MAX_PAGE_BYTES + 1], 0).is_none());
    }
}
