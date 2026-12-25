//! Listing, paging and deleting stored conversations.

use super::*;

/// The on-disk state of one log as `list` saw it. The change time is compared as well as
/// the version, because a program can put a modification time back but not a change time.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LogStamp {
    version: HistoryFileVersion,
    changed: (i64, i64),
}

fn log_stamp(file: &File) -> io::Result<Option<LogStamp>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let version = history_file_version(file)?;
        let metadata = file.metadata()?;
        Ok(Some(LogStamp {
            version,
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }))
    }
    // Without an inode and a change time a replaced file cannot be told apart, so
    // nothing is remembered and every listing reads every record.
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(None)
    }
}

/// What a complete, authenticated read of one log found.
#[derive(Clone, Copy)]
struct ListedLog {
    stamp: LogStamp,
    format: LogFormat,
    valid_end: u64,
    count: u64,
    last: Option<u64>,
}

impl ListedLog {
    /// Whether the records counted then are still the start of the log: the file is
    /// untouched, or it only became longer within the same generation. In the second case
    /// the earlier records are not authenticated again.
    fn still_begins(&self, stamp: LogStamp, format: LogFormat) -> bool {
        let (old, new) = (self.stamp.version, stamp.version);
        self.format == format
            && !format.needs_migration()
            && (self.stamp == stamp
                || (old.device == new.device && old.inode == new.inode && old.length < new.length))
    }
}

type ListedLogs = HashMap<String, ListedLog>;

/// Remembers in memory what listing found, so that it does not decrypt every record of
/// every conversation each time. It holds peer ids, message counts and times of the last
/// messages, so it is dropped with the identity (`forget_listed_conversations`).
#[derive(Default)]
pub(crate) struct ListCache(Mutex<HashMap<PathBuf, Arc<ListedLogs>>>);

static LIST_CACHE: OnceLock<Mutex<Arc<ListCache>>> = OnceLock::new();

/// The cache for listings that start now. A listing that is still running when the
/// identity is dropped keeps the old one, which is freed when it finishes.
pub(crate) fn list_cache() -> Arc<ListCache> {
    let current = LIST_CACHE.get_or_init(Default::default);
    Arc::clone(&current.lock().unwrap_or_else(|error| error.into_inner()))
}

pub(crate) fn forget_listed_conversations() {
    let current = LIST_CACHE.get_or_init(Default::default);
    *current.lock().unwrap_or_else(|error| error.into_inner()) = Arc::default();
}

/// Read the records that `reader` has not passed yet and return the time of the last one.
fn read_to_end(reader: &mut HistoryReader, mut last: Option<u64>) -> io::Result<Option<u64>> {
    while let Some(message) = reader.next_record()? {
        last = Some(message.unix_time);
    }
    Ok(last)
}

impl History {
    /// Re-encrypts every conversation of `source`, with its linked keys, into the
    /// directory of `replacement`.
    ///
    /// The directory must be new and not yet read by anything: the caller removes it on
    /// error and makes `replacement` current only after this returns. That is why no
    /// conversation is registered or anchored on its own. Each log is written and
    /// synced once, then the index and the anchor file are written once for all of them;
    /// doing it per conversation rewrote both files, and synced them, every time.
    ///
    /// A source log that does not match its anchor is copied as it is, and its new
    /// anchor makes the copy fail the same comparison. So the finding is shown when the
    /// conversation is next opened, instead of the copy being recorded as intact.
    pub(crate) fn copy_to_new_identity(
        source: &Identity,
        replacement: &Identity,
    ) -> io::Result<()> {
        let mut peers = Self::known_peer_ids(source)?;
        let mut seen = HashSet::new();
        peers.retain(|peer_id| seen.insert(peer_id.clone()));
        if peers.is_empty() {
            return Ok(());
        }
        let identity_id = replacement.public_id();
        let key = replacement.storage_key();
        let index_key = derive_index_key(&key);
        let directory = data_directory()?.join(&identity_id);
        let source_directory = data_directory()?.join(source.public_id());
        let source_anchors = crate::anchor::load_all(
            &source.storage_key(),
            &source.public_id(),
            &source_directory,
        );
        let mut anchors = Vec::with_capacity(peers.len());
        for peer_id in &peers {
            // Read one record at a time, so memory does not grow with the history. The
            // source is only read: an incomplete record is reported, never repaired.
            let mut reader = Self::reader_for_identity_copy(source, peer_id)?;
            let file = crate::fsutil::private_options()
                .create_new(true)
                .write(true)
                .open(directory.join(format!(
                    "{}.adlog",
                    opaque_conversation_name(&index_key, peer_id)
                )))?;
            set_private_file(&file)?;
            let mut output = io::BufWriter::new(file);
            let format = write_log_header(&mut output)?;
            let mut records = 0_u64;
            loop {
                match reader.next_record() {
                    Ok(Some(message)) => {
                        output.write_all(&encode_record(
                            &key,
                            &identity_id,
                            peer_id,
                            records,
                            &format,
                            &message,
                        )?)?;
                        records = records
                            .checked_add(1)
                            .ok_or_else(|| invalid_data("history record index overflow"))?;
                    }
                    Ok(None) => break,
                    Err(_) if reader.was_truncated() => {
                        return Err(invalid_data("source history has an incomplete record"));
                    }
                    Err(error) => return Err(error),
                }
            }
            output.flush()?;
            output.get_ref().sync_all()?;
            if let LogFormat::V3 { generation } = format {
                let recorded = source_anchors
                    .as_ref()
                    .map(|anchors| anchors.get(&peer_id.to_ascii_lowercase()));
                let copied = crate::anchor::Anchor {
                    generation,
                    records,
                    pending: None,
                };
                let anchor = match (anchor_finding(recorded, &reader.format, records), recorded) {
                    (None, _) => copied,
                    (Some(IntegrityWarning::Truncated { recorded, .. }), _) => {
                        crate::anchor::Anchor {
                            records: recorded,
                            ..copied
                        }
                    }
                    // The generations it names are not the copy's either.
                    (Some(IntegrityWarning::UnknownGeneration), Ok(Some(recorded))) => *recorded,
                    (Some(_), _) => crate::anchor::Anchor::UNVERIFIABLE,
                };
                anchors.push((peer_id.as_str(), anchor));
            }
            copy_linked_keys_to(source, replacement, peer_id)?;
        }
        // Both renames sync the directory, which also makes the new log files' entries
        // durable.
        write_index(replacement, &identity_id, &directory, &peers)?;
        crate::anchor::store_new(&key, &identity_id, &directory, &anchors)
    }

    pub(crate) fn estimate_transfer(
        identity: &Identity,
        peer_id: &str,
        request_id: &str,
    ) -> io::Result<(HistoryReader, usize, u64)> {
        let mut reader = Self::reader_for_identity_copy(identity, peer_id)?;
        let mut count = 0usize;
        let mut bytes = 0u64;
        while let Some(message) = reader.next_record()? {
            let frame = encode_transfer_chunk(&message, request_id, 0)?;
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid_data("history record count overflow"))?;
            bytes = bytes.saturating_add(frame.len() as u64);
        }
        reader.rewind()?;
        Ok((reader, count, bytes))
    }

    /// Read the existing encrypted index without opening or creating histories.
    pub(crate) fn known_peer_ids(identity: &Identity) -> io::Result<Vec<String>> {
        let identity_id = identity.public_id();
        let directory = data_directory()?.join(&identity_id);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        read_index(identity, &identity_id, &directory)
    }

    pub fn list(identity: &Identity) -> io::Result<Vec<Summary>> {
        Self::list_with(identity, &list_cache())
    }

    /// `list` with the cache chosen by the caller, who takes it while the identity is
    /// known to be logged in.
    pub(crate) fn list_with(identity: &Identity, cache: &ListCache) -> io::Result<Vec<Summary>> {
        let identity_id = identity.public_id();
        let directory = data_directory()?.join(&identity_id);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let peers = read_index(identity, &identity_id, &directory)?;
        // The cache is locked only to take and to put back this snapshot, never while a
        // log is read.
        let known = cache
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&directory)
            .cloned()
            .unwrap_or_default();
        let mut listed = ListedLogs::with_capacity(peers.len());
        let mut summaries = Vec::with_capacity(peers.len());
        for peer_id in peers {
            // The stamp is taken under the same lock that fixes the reader's length.
            let (mut reader, stamp) = Self::locked_reader(identity, &peer_id, |reader| {
                log_stamp(reader.file.get_ref())
            })?;
            let format = reader.format;
            let mut found = None;
            if let (Some(old), Some(stamp)) = (known.get(&peer_id), stamp) {
                if old.still_begins(stamp, format) {
                    reader.resume_at(old.valid_end, old.count)?;
                    // A log that was cut and then appended to also looks longer. Its
                    // records do not line up with the old position, so this fails and the
                    // whole log is read below, which decides whether it is an error.
                    found = read_to_end(&mut reader, old.last).ok();
                    if found.is_none() {
                        reader.rewind()?;
                    }
                }
            }
            let last_message = match found {
                Some(last) => last,
                None => read_to_end(&mut reader, None)?,
            };
            if let Some(stamp) = stamp.filter(|stamp| stamp.version.length == reader.end) {
                listed.insert(
                    peer_id.clone(),
                    ListedLog {
                        stamp,
                        format,
                        valid_end: reader.valid_end(),
                        count: reader.index(),
                        last: last_message,
                    },
                );
            }
            summaries.push(Summary {
                peer_id,
                message_count: usize::try_from(reader.index())
                    .map_err(|_| invalid_data("history record count overflow"))?,
                last_message,
            });
        }
        cache
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(directory, Arc::new(listed));
        summaries.sort_by_key(|summary| std::cmp::Reverse(summary.last_message));
        Ok(summaries)
    }

    pub(crate) fn read_page(
        identity: &Identity,
        peer_id: &str,
        cursor: Option<&HistoryPageCursor>,
        limit: usize,
    ) -> io::Result<HistoryPage> {
        validate_peer_id(peer_id)?;
        if limit == 0 || limit > 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid history page size",
            ));
        }
        let identity_id = identity.public_id();
        let peer_id = peer_id.to_ascii_lowercase();
        let key = identity.storage_key();
        let path = data_directory()?.join(&identity_id).join(format!(
            "{}.adlog",
            opaque_conversation_name(&derive_index_key(&key), &peer_id)
        ));
        let operation_lock = conversation_operation_lock(&identity_id, &peer_id)?;
        let operation_guard = operation_lock
            .lock()
            .map_err(|_| io::Error::other("conversation lock unavailable"))?;
        let file_lock = acquire_conversation_file_lock(identity, &peer_id)?;
        let file = File::open(&path)?;
        let version = history_file_version(&file)?;
        let token = format!(
            "{:x}-{:x}-{:x}-{:x}",
            version.device, version.inode, version.length, version.modified_nanos
        );
        if cursor.is_some_and(|cursor| cursor.version != token) {
            unlock_conversation_file(file_lock);
            drop(operation_guard);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "history changed; reload required",
            ));
        }
        let mut reader = if let Some(cursor) = cursor {
            open_history_reader_from(
                path,
                Zeroizing::new(*key),
                identity_id,
                peer_id,
                cursor.offset,
                cursor.index,
            )?
        } else {
            open_history_reader(path, Zeroizing::new(*key), identity_id, peer_id)?
        };
        unlock_conversation_file(file_lock);
        drop(operation_guard);
        let mut entries = Vec::with_capacity(limit);
        while entries.len() < limit {
            let index = reader.index();
            let Some(message) = reader.next_record()? else {
                break;
            };
            entries.push(HistoryPageEntry { index, message });
        }
        let next = if reader.has_remaining()? {
            Some(HistoryPageCursor {
                version: token.clone(),
                offset: reader.position()?,
                index: reader.index(),
            })
        } else {
            None
        };
        Ok(HistoryPage {
            entries,
            version: token,
            next,
        })
    }

    pub(crate) fn delete_indices_if_version(
        identity: &Identity,
        peer_id: &str,
        expected_version: &str,
        selected: &HashSet<usize>,
    ) -> io::Result<HistoryDeleteSummary> {
        if selected.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no history messages selected",
            ));
        }
        Self::delete_filtered(
            identity,
            peer_id,
            Some(expected_version),
            |index, _| usize::try_from(index).map_or(true, |index| !selected.contains(&index)),
            |count| {
                if selected.iter().any(|index| *index as u64 >= count) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "selected message index is outside history",
                    ));
                }
                Ok(())
            },
        )
    }

    pub(crate) fn delete_time_range(
        identity: &Identity,
        peer_id: &str,
        start: u64,
        end: u64,
    ) -> io::Result<HistoryDeleteSummary> {
        if start > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid history date range",
            ));
        }
        Self::delete_filtered(
            identity,
            peer_id,
            None,
            |_, message| message.unix_time < start || message.unix_time > end,
            |_| Ok(()),
        )
    }

    pub(crate) fn delete_filtered(
        identity: &Identity,
        peer_id: &str,
        expected_version: Option<&str>,
        keep: impl FnMut(u64, &StoredMessage) -> bool,
        validate: impl FnOnce(u64) -> io::Result<()>,
    ) -> io::Result<HistoryDeleteSummary> {
        validate_peer_id(peer_id)?;
        let identity_id = identity.public_id();
        let peer_id = peer_id.to_ascii_lowercase();
        let key = identity.storage_key();
        let directory = data_directory()?.join(&identity_id);
        let path = directory.join(format!(
            "{}.adlog",
            opaque_conversation_name(&derive_index_key(&key), &peer_id)
        ));
        let operation_lock = conversation_operation_lock(&identity_id, &peer_id)?;
        let _operation_guard = operation_lock
            .lock()
            .map_err(|_| io::Error::other("conversation lock unavailable"))?;
        let file_lock = acquire_conversation_file_lock(identity, &peer_id)?;
        let result = (|| {
            let source = File::open(&path)?;
            let version = history_file_version(&source)?;
            let token = format!(
                "{:x}-{:x}-{:x}-{:x}",
                version.device, version.inode, version.length, version.modified_nanos
            );
            if expected_version.is_some_and(|expected| token != expected) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "history changed; reload required",
                ));
            }
            let mut reader = history_reader_from_file(
                source,
                Zeroizing::new(*key),
                identity_id.clone(),
                peer_id.clone(),
            )?;
            let format = reader.format;
            let append_file = crate::fsutil::private_options()
                .read(true)
                .append(true)
                .open(&path)?;
            let mut history = History {
                file: append_file,
                path,
                key,
                identity_id,
                peer_id,
                next_index: 0,
                file_version: version,
                format,
                integrity_warning: None,
                anchor_suspect: false,
                operation_lock: Arc::clone(&operation_lock),
            };
            history.replace_filtered_unlocked(&mut reader, keep, validate)
        })();
        unlock_conversation_file(file_lock);
        result
    }

    pub fn delete_conversation(identity: &Identity, peer_id: &str) -> io::Result<()> {
        validate_peer_id(peer_id)?;
        let identity_id = identity.public_id();
        let peer_id = peer_id.to_ascii_lowercase();
        let directory = data_directory()?.join(&identity_id);
        let key = identity.storage_key();
        let path = directory.join(format!(
            "{}.adlog",
            opaque_conversation_name(&derive_index_key(&key), &peer_id)
        ));
        let operation_lock = conversation_operation_lock(&identity_id, &peer_id)?;
        let _operation_guard = operation_lock
            .lock()
            .map_err(|_| io::Error::other("conversation lock unavailable"))?;
        let _file_lock = acquire_conversation_file_lock(identity, &peer_id)?;
        let lock = INDEX_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = lock
            .lock()
            .map_err(|_| io::Error::other("history index unavailable"))?;
        let mut peers = read_index(identity, &identity_id, &directory)?;
        if !peers.iter().any(|existing| existing == &peer_id) {
            return Ok(());
        }
        let tombstone = directory.join(format!(
            ".deleted-{}.tmp",
            crate::hex::encode(&random_nonce()?)
        ));
        if path.exists() {
            crate::fsutil::rename_durable(&path, &tombstone)?;
        }
        peers.retain(|existing| existing != &peer_id);
        if let Err(error) = write_index(identity, &identity_id, &directory, &peers) {
            if tombstone.exists() {
                #[cfg(test)]
                let restore_result = if test_failure(FAIL_DELETE_RESTORE) {
                    Err(io::Error::other(
                        "injected prior conversation restore failure",
                    ))
                } else {
                    crate::fsutil::rename_durable(&tombstone, &path)
                };
                #[cfg(not(test))]
                let restore_result = crate::fsutil::rename_durable(&tombstone, &path);
                if let Err(restore_error) = restore_result {
                    return Err(io::Error::other(format!(
                        "history index update failed ({error}); restoring prior conversation failed ({restore_error}); recoverable file: {}",
                        tombstone.display()
                    )));
                }
            }
            return Err(error);
        }
        if tombstone.exists() {
            // The index update is the logical delete. A leftover encrypted
            // tombstone must not make callers believe the operation rolled back.
            let _ = std::fs::remove_file(tombstone);
        }
        if let Err(error) = crate::anchor::store(&key, &identity_id, &directory, &peer_id, None) {
            eprintln!("대화 기록 상태를 지우지 못했습니다: {error}");
        }
        Ok(())
    }
}
