//! A stand-in for the durable cell log.
//!
//! ADR-0001 D4 and D5 put Ember's records in InfinityDB's cell log as `EngineBatch` records,
//! through a durable-cell crate that is still to be extracted from `inf-server`. Neither
//! exists upstream yet. `DevLog` is what the kernel uses until they do: it carries the same
//! `EngineBatch { engine, shard, owner_epoch, bytes }` in frames of its own, through the
//! same driver ops (`LogWrite` with a linked fsync), and gives the same answer the kernel
//! needs, a durable watermark.
//!
//! What it is not: InfinityDB's log. It has no segments, no checkpoints, no group-commit
//! ledger and no device probe, and its recovery only cuts a torn tail. It is enough for the
//! simulator and for `emberd dev`. The kernel reaches it through this module's few methods
//! so that the swap is local.
//!
//! ```text
//! frame   = magic: u32 | len: u32 | first_lsn: u64 | count: u32 | crc: u32 | payload
//! payload = count × { engine: u8, shard: u32, owner_epoch: u64, boot: u64, len: u32, bytes }
//! crc     = CRC32C of the first 20 header bytes and the payload
//! ```
//!
//! One LSN names one batch. A frame holds the batches staged in one loop iteration, or in
//! several when a frame was still in flight.

use ember_types::Lsn;
use ember_types::codec::{Reader, Writer};
use inf_foundation::FileOffset;
use inf_runtime::{
    Completion, CompletionResult, CompletionToken, IoOp, LoopCx, RawFd, StableBytes, TokenClass,
    WriteBarrier,
};

/// The `engine` field of Ember's batches.
pub const EMBER_ENGINE: u8 = 1;
/// The most bytes that may wait for a frame. A full log refuses new batches until a frame
/// leaves, which is the kernel's backpressure.
pub const STAGING_BYTES_MAX: usize = 4 << 20;

const MAGIC: u32 = u32::from_le_bytes(*b"EMBF");
const FRAME_HEADER_BYTES: usize = 24;
const CRC_AT: usize = 20;
const BATCH_HEADER_BYTES: usize = 1 + 4 + 8 + 8 + 4;

/// The log cannot take a batch now.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StageError {
    /// The staging buffer is full. Try again after the next frame leaves.
    Full,
    /// The log stopped after an I/O error.
    Failed,
    /// The batch is larger than the staging buffer, or the LSN counter is exhausted.
    TooLarge,
}

/// Counters for tests and metrics.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevLogStats {
    /// Batches staged.
    pub batches: u64,
    /// Frames handed to the driver.
    pub frames_sealed: u64,
    /// Frames whose fsync completed.
    pub frames_durable: u64,
    /// Bytes handed to the driver.
    pub bytes_written: u64,
}

/// A frame the driver is writing. The bytes stay in this box, at one address, until the
/// frame's fsync completes or the log is dropped.
struct InFlight {
    bytes: Box<[u8]>,
    last: Lsn,
    sequence: u32,
    written: bool,
}

/// See the module documentation.
pub struct DevLog {
    fd: RawFd,
    offset: u64,
    last_lsn: Lsn,
    durable: Lsn,
    staged: Writer,
    staged_count: u32,
    staged_first: Lsn,
    in_flight: Option<InFlight>,
    failed: bool,
    boot: u64,
    stats: DevLogStats,
}

impl DevLog {
    /// A log on an empty file.
    #[must_use]
    pub fn new(fd: RawFd) -> DevLog {
        DevLog::resume(fd, 0, Lsn::ZERO)
    }

    /// A log that continues a recovered file: the next frame goes to `offset`, and the next
    /// batch takes the LSN after `last_lsn`. Everything up to `last_lsn` is durable, since
    /// recovery read it from the disk.
    #[must_use]
    pub fn resume(fd: RawFd, offset: u64, last_lsn: Lsn) -> DevLog {
        DevLog {
            fd,
            offset,
            last_lsn,
            durable: last_lsn,
            staged: Writer::new(),
            staged_count: 0,
            staged_first: Lsn::ZERO,
            in_flight: None,
            failed: false,
            boot: 0,
            stats: DevLogStats::default(),
        }
    }

    /// Sets the owner's boot counter, which every batch staged from now on carries. A
    /// reader needs it to open the batch's sealed records (ADR-0004 D7), and the batch has
    /// no field for it, so it travels beside the owner epoch.
    #[must_use]
    pub fn with_boot(mut self, boot: u64) -> DevLog {
        self.boot = boot;
        self
    }

    /// Stages one batch for the next frame and returns its LSN. The batch is durable once
    /// [`DevLog::durable`] reaches that LSN.
    ///
    /// # Errors
    /// See [`StageError`]. Nothing is staged on error.
    pub fn stage(&mut self, shard: u32, owner_epoch: u64, bytes: &[u8]) -> Result<Lsn, StageError> {
        if self.failed {
            return Err(StageError::Failed);
        }
        let Ok(len) = u32::try_from(bytes.len()) else {
            return Err(StageError::TooLarge);
        };
        let size = BATCH_HEADER_BYTES + bytes.len();
        if size > STAGING_BYTES_MAX {
            return Err(StageError::TooLarge);
        }
        if self.staged.len() + size > STAGING_BYTES_MAX {
            return Err(StageError::Full);
        }
        let (Some(lsn), Some(count)) = (self.last_lsn.next(), self.staged_count.checked_add(1))
        else {
            return Err(StageError::TooLarge);
        };
        if self.staged_count == 0 {
            self.staged_first = lsn;
        }
        self.staged.u8(EMBER_ENGINE);
        self.staged.u32(shard);
        self.staged.u64(owner_epoch);
        self.staged.u64(self.boot);
        self.staged.u32(len);
        self.staged.raw(bytes);
        self.staged_count = count;
        self.last_lsn = lsn;
        self.stats.batches += 1;
        Ok(lsn)
    }

    /// The loop's LOG step: seals what is staged into one frame and queues its write with a
    /// linked fsync. One frame is in flight at a time, so batches staged meanwhile leave
    /// together in the next one.
    #[allow(unsafe_code, reason = "one frame handed to the driver by address (see SAFETY)")]
    pub fn seal(&mut self, cx: &mut LoopCx<'_>) {
        if self.failed || self.staged_count == 0 || self.in_flight.is_some() {
            return;
        }
        let payload = std::mem::take(&mut self.staged).into_vec();
        let (Ok(len), Ok(offset), Ok(sequence)) = (
            u32::try_from(payload.len()),
            FileOffset::new(self.offset),
            u32::try_from(self.stats.frames_sealed),
        ) else {
            self.failed = true;
            return;
        };
        let mut frame = Writer::new();
        frame.u32(MAGIC);
        frame.u32(len);
        frame.u64(self.staged_first.get());
        frame.u32(self.staged_count);
        let crc = inf_simd::crc32c_update(inf_simd::crc32c(frame.as_slice()), &payload);
        frame.u32(crc);
        frame.raw(&payload);
        let bytes = frame.into_vec().into_boxed_slice();
        let frame_bytes = bytes.len() as u64;

        let frame = self.in_flight.insert(InFlight {
            bytes,
            last: self.last_lsn,
            sequence,
            written: false,
        });
        // SAFETY: the bytes live in `frame.bytes`, a boxed slice that is never written to or
        // reallocated. The box is dropped only when `in_flight` is cleared, which happens
        // after the write's `LogWritten` and the fsync's `Synced`, or when the log itself is
        // dropped. A log that failed keeps the frame, so an op still in the driver never
        // outlives its bytes while the log is alive.
        let data = unsafe { StableBytes::new(&frame.bytes) };
        cx.push(IoOp::LogWrite {
            fd: self.fd,
            offset,
            data,
            token: CompletionToken::new(TokenClass::LogWrite, 0, sequence),
            barrier: WriteBarrier::LinkedFsync {
                fsync_token: CompletionToken::new(TokenClass::Fsync, 0, sequence),
            },
        });
        self.offset += frame_bytes;
        self.staged_count = 0;
        self.stats.frames_sealed += 1;
        self.stats.bytes_written += frame_bytes;
    }

    /// Takes a completion if it belongs to the log, and gives it back if it does not.
    ///
    /// Only `Synced` moves the durable watermark. A failed write or fsync stops the log: it
    /// never retries an fsync and never reports anything past the failure as durable.
    pub fn on_completion(&mut self, completion: Completion) -> Option<Completion> {
        if !matches!(completion.token.class(), TokenClass::LogWrite | TokenClass::Fsync) {
            return Some(completion);
        }
        let Some(frame) = self.in_flight.as_mut() else {
            self.failed = true;
            return None;
        };
        if completion.token.generation() != frame.sequence {
            self.failed = true;
            return None;
        }
        match (completion.token.class(), completion.result) {
            (TokenClass::LogWrite, CompletionResult::LogWritten) => frame.written = true,
            (TokenClass::Fsync, CompletionResult::Synced) if frame.written => {
                self.durable = frame.last;
                self.in_flight = None;
                self.stats.frames_durable += 1;
            }
            _ => self.failed = true,
        }
        None
    }

    /// The durable watermark: every batch at or below it is on stable storage.
    #[must_use]
    pub fn durable(&self) -> Lsn {
        self.durable
    }

    /// The LSN of the last batch staged.
    #[must_use]
    pub fn last_staged(&self) -> Lsn {
        self.last_lsn
    }

    /// Whether the log stopped after an I/O error.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Whether batches are staged and no frame is in flight: the next LOG step has work the
    /// loop cannot see, so the cell must not park.
    #[must_use]
    pub fn wants_seal(&self) -> bool {
        !self.failed && self.staged_count > 0 && self.in_flight.is_none()
    }

    /// Whether nothing is staged and nothing is in flight.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.staged_count == 0 && self.in_flight.is_none()
    }

    /// The log's counters.
    #[must_use]
    pub fn stats(&self) -> DevLogStats {
        self.stats
    }
}

/// One batch read back from a log file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredBatch {
    /// The batch's LSN.
    pub lsn: Lsn,
    /// The engine that wrote it.
    pub engine: u8,
    /// The `shard` field.
    pub shard: u32,
    /// The owner epoch.
    pub owner_epoch: u64,
    /// The owner's boot counter when it staged the batch.
    pub boot: u64,
    /// The batch's bytes.
    pub bytes: Vec<u8>,
}

/// What a log file holds after a crash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Every batch of every whole frame, in LSN order.
    pub batches: Vec<RecoveredBatch>,
    /// The length of the valid prefix: where the next frame goes.
    pub valid_bytes: u64,
    /// The LSN of the last recovered batch, or `Lsn::ZERO`.
    pub last_lsn: Lsn,
}

/// Reads a log file's valid prefix.
///
/// The scan stops at the first frame that is cut short, fails its checksum or does not
/// continue the LSN sequence. Everything after that point is a torn tail: frames that were
/// written and never covered by a completed fsync. An acknowledged batch is never in the
/// tail, because an fsync covers every earlier byte of the file.
#[must_use]
pub fn recover(image: &[u8]) -> Recovery {
    recover_after(image, Lsn::ZERO)
}

/// Reads frames from `image`, which starts at a frame boundary after the batch `last_lsn`.
/// A reader that follows a growing log calls this with the bytes it has not read yet.
#[must_use]
pub fn recover_after(image: &[u8], last_lsn: Lsn) -> Recovery {
    let mut recovery = Recovery { last_lsn, ..Recovery::default() };
    let mut at = 0usize;
    while let Some((frame_len, batches)) = read_frame(&image[at..], recovery.last_lsn) {
        recovery.last_lsn = batches.last().map_or(recovery.last_lsn, |batch| batch.lsn);
        recovery.batches.extend(batches);
        at += frame_len;
    }
    recovery.valid_bytes = at as u64;
    recovery
}

/// One whole frame at the start of `bytes` that continues after `previous`, or `None`.
fn read_frame(bytes: &[u8], previous: Lsn) -> Option<(usize, Vec<RecoveredBatch>)> {
    let mut header = Reader::new(bytes.get(..FRAME_HEADER_BYTES)?);
    let (magic, len, first_lsn, count, crc) = (
        header.u32().ok()?,
        header.u32().ok()?,
        header.u64().ok()?,
        header.u32().ok()?,
        header.u32().ok()?,
    );
    if magic != MAGIC || count == 0 || Some(Lsn::new(first_lsn)) != previous.next() {
        return None;
    }
    let frame_len = FRAME_HEADER_BYTES.checked_add(len as usize)?;
    let payload = bytes.get(FRAME_HEADER_BYTES..frame_len)?;
    if inf_simd::crc32c_update(inf_simd::crc32c(&bytes[..CRC_AT]), payload) != crc {
        return None;
    }
    let mut input = Reader::new(payload);
    let mut batches = Vec::with_capacity(count.min(1024) as usize);
    for index in 0..u64::from(count) {
        let (engine, shard, owner_epoch) = (input.u8().ok()?, input.u32().ok()?, input.u64().ok()?);
        let boot = input.u64().ok()?;
        let body = input.bytes().ok()?;
        batches.push(RecoveredBatch {
            lsn: Lsn::new(first_lsn.checked_add(index)?),
            engine,
            shard,
            owner_epoch,
            boot,
            bytes: body.to_vec(),
        });
    }
    input.finish().ok()?;
    Some((frame_len, batches))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a file image the way `seal` does, without a loop.
    fn image_of(frames: &[&[(u32, u64, &[u8])]]) -> Vec<u8> {
        let mut image = Vec::new();
        let mut lsn = 0u64;
        for frame in frames {
            let mut payload = Writer::new();
            for (shard, epoch, bytes) in *frame {
                payload.u8(EMBER_ENGINE);
                payload.u32(*shard);
                payload.u64(*epoch);
                payload.u64(0);
                payload.bytes("batch", bytes).expect("small");
            }
            let mut out = Writer::new();
            out.u32(MAGIC);
            out.u32(payload.len() as u32);
            out.u64(lsn + 1);
            out.u32(frame.len() as u32);
            let crc = inf_simd::crc32c_update(inf_simd::crc32c(out.as_slice()), payload.as_slice());
            out.u32(crc);
            out.raw(payload.as_slice());
            image.extend_from_slice(out.as_slice());
            lsn += frame.len() as u64;
        }
        image
    }

    #[test]
    fn whole_frames_are_recovered_in_lsn_order() {
        let image = image_of(&[&[(1, 7, b"a"), (2, 7, b"bb")], &[(1, 7, b"ccc")]]);
        let recovery = recover(&image);
        assert_eq!(recovery.valid_bytes, image.len() as u64);
        assert_eq!(recovery.last_lsn, Lsn::new(3));
        let seen: Vec<(u64, u32, &[u8])> =
            recovery.batches.iter().map(|b| (b.lsn.get(), b.shard, &b.bytes[..])).collect();
        assert_eq!(seen, [(1, 1, &b"a"[..]), (2, 2, &b"bb"[..]), (3, 1, &b"ccc"[..])]);
        assert!(recovery.batches.iter().all(|b| b.engine == EMBER_ENGINE && b.owner_epoch == 7));
    }

    #[test]
    fn a_torn_tail_is_cut_at_the_last_whole_frame() {
        let first = image_of(&[&[(1, 1, b"first")]]);
        let both = image_of(&[&[(1, 1, b"first")], &[(1, 1, b"second")]]);
        // Every cut inside the second frame leaves exactly the first.
        for cut in first.len()..both.len() {
            let recovery = recover(&both[..cut]);
            assert_eq!(recovery.valid_bytes, first.len() as u64, "cut at {cut}");
            assert_eq!(recovery.batches.len(), 1);
        }
        // Every changed byte of the second frame drops it, and never the first.
        for index in first.len()..both.len() {
            let mut changed = both.clone();
            changed[index] ^= 0x40;
            let recovery = recover(&changed);
            assert_eq!(recovery.batches.len(), 1, "byte {index}");
            assert_eq!(recovery.last_lsn, Lsn::new(1));
        }
        // Zeros after the valid prefix, as a preallocated file has, end the scan.
        let mut padded = first.clone();
        padded.extend_from_slice(&[0; 64]);
        assert_eq!(recover(&padded).valid_bytes, first.len() as u64);
        assert_eq!(recover(&[]), Recovery::default());
    }

    #[test]
    fn a_frame_that_skips_an_lsn_ends_the_scan() {
        let first = image_of(&[&[(1, 1, b"a")]]);
        // A second file's first frame also starts at LSN 1, so it does not continue the first.
        let mut image = first.clone();
        image.extend_from_slice(&first);
        assert_eq!(recover(&image).batches.len(), 1);
    }

    #[test]
    fn staging_assigns_lsns_and_refuses_when_full() {
        let mut log = DevLog::resume(3, 100, Lsn::new(41));
        assert_eq!(log.durable(), Lsn::new(41));
        assert_eq!(log.stage(1, 1, b"x"), Ok(Lsn::new(42)));
        assert_eq!(log.stage(2, 1, b"y"), Ok(Lsn::new(43)));
        assert!(log.wants_seal());
        assert!(!log.is_idle());
        let big = vec![0u8; STAGING_BYTES_MAX];
        assert_eq!(log.stage(1, 1, &big), Err(StageError::TooLarge));
        let most = vec![0u8; STAGING_BYTES_MAX - 30];
        assert_eq!(log.stage(1, 1, &most), Err(StageError::Full));
        // A refused batch takes no LSN.
        assert_eq!(log.last_staged(), Lsn::new(43));
        assert_eq!(log.stats().batches, 2);
    }
}
