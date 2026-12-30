/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

//! Swift standard library entry points.
//!
//! Swift binaries carry the generic half of the stdlib: `Hasher`'s
//! `combine`/`finalize`, `String`'s small-string fast paths and most of
//! `Hashable` are `@inlinable` and are therefore compiled into the app
//! itself. What remains in `libswiftCore.dylib` — and therefore has to be
//! answered here, because that dylib is routed to HLE — is the handful of
//! non-inlinable entry points. For `Hasher` those are the initializers: they
//! fill in the 72-byte hasher state that the inlined code then mutates.

use i2d64_core::abi::{HostFn, Regs};
use i2d64_core::env::Environment;
use i2d64_core::mem::GuestUSize;

/// Size of `Swift.Hasher` in bytes.
///
/// `Hasher` wraps `_Core`, which is `{ _buffer: _TailBuffer, _state: _State }`
/// — one `UInt64` of tail buffer followed by the eight `UInt64` SipHash state
/// words. Neither type is resilient: the layout is frozen in the stdlib ABI
/// and has been identical from Swift 5.0 through the current 6.x sources, so
/// writing all 72 bytes cannot overrun the caller's return slot.
pub const HASHER_SIZE: GuestUSize = 72;

/// SipHash-1-3 key, exactly as `Hasher._State` initializes it.
const SIPHASH_V0: u64 = 0x736f_6d65_7073_6575;
const SIPHASH_V1: u64 = 0x646f_7261_6e64_6f6d;
const SIPHASH_V2: u64 = 0x6c79_6765_6e65_7261;
const SIPHASH_V3: u64 = 0x7465_6462_7974_6573;

/// State owned by the Swift stdlib emulation.
#[derive(Debug, Clone, Copy)]
pub struct SwiftState {
    /// `Hasher._executionSeed`: mixed into every hasher the process creates.
    pub execution_seed: (u64, u64),
    /// Lazily built `__swiftEmptyArrayStorage`, `__swiftEmptyDictionarySingleton`
    /// and `__swiftEmptySetSingleton` objects (index 0/1/2; 0 = not built).
    pub empty_singletons: [GuestUSize; 3],
}

impl Default for SwiftState {
    fn default() -> Self {
        Self::new()
    }
}

impl SwiftState {
    pub fn new() -> SwiftState {
        SwiftState {
            execution_seed: process_seed(),
            empty_singletons: [0; 3],
        }
    }

    /// Deterministic variant, for tests.
    pub fn with_seed(seed: (u64, u64)) -> SwiftState {
        SwiftState {
            execution_seed: seed,
            empty_singletons: [0; 3],
        }
    }
}

/// Per-process hashing seed.
///
/// A `Hasher` the guest handed us must be a writable 72-byte block; the
/// per-thread allocator's blocks are not in the tracked region list, so this
/// goes through `is_writable`, which accepts any valid guest pointer.
fn hasher_writable(env: &Environment, hasher: GuestUSize) -> bool {
    hasher != 0 && env.memory.is_writable(hasher, HASHER_SIZE)
}

/// The stdlib draws this from the platform RNG, or uses zeros when
/// `SWIFT_DETERMINISTIC_HASHING=1` (the supported way to make `Hasher`
/// repeatable, e.g. for reproducible tests). We honour the same switch, so a
/// guest that sets it gets hash values that are stable across runs.
fn process_seed() -> (u64, u64) {
    if let Ok(value) = std::env::var("SWIFT_DETERMINISTIC_HASHING") {
        if value.trim() == "1" {
            return (0, 0);
        }
    }
    let mut bytes = [0u8; 16];
    if let Ok(mut rng) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if rng.read_exact(&mut bytes).is_ok() {
            return (
                u64::from_le_bytes(bytes[..8].try_into().unwrap_or_default()),
                u64::from_le_bytes(bytes[8..].try_into().unwrap_or_default()),
            );
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (
        nanos ^ 0xa076_1d64_78bd_642f,
        nanos.rotate_left(29) ^ 0xe703_7ed1_a0b4_28db,
    )
}

/// The eight SipHash state words a fresh hasher starts from.
///
/// `Hasher(_seed:)` XORs the caller's seed into the first execution-seed word
/// only (`_State.init(seed:)` in `SipHash.swift`); every other word comes
/// straight from the execution seed. The four reserved words stay zero.
pub fn hasher_state(execution_seed: (u64, u64), seed: Option<u64>) -> [u64; 8] {
    let (word0, word1) = match seed {
        Some(seed) => (execution_seed.0 ^ seed, execution_seed.1),
        None => execution_seed,
    };
    [
        SIPHASH_V0 ^ word0,
        SIPHASH_V1 ^ word1,
        SIPHASH_V2 ^ word0,
        SIPHASH_V3 ^ word1,
        0,
        0,
        0,
        0,
    ]
}

/// Publish a hasher state into the caller's indirect return slot.
///
/// A Swift struct this large is returned through the buffer the caller
/// passes in `x8`; a value-type initializer writes its result there and hands
/// the same address back in `x0`.
fn return_hasher(env: &mut Environment, regs: &mut Regs, state: [u64; 8]) {
    let dst = regs.x[8];
    if dst != 0 && env.memory.is_writable(dst, HASHER_SIZE) {
        unsafe {
            crate::guest_write_u64(dst, 0);
            for (index, word) in state.iter().enumerate() {
                crate::guest_write_u64(dst + 8 + index as GuestUSize * 8, *word);
            }
        }
    } else {
        i2d64_log::log_warn!(
            "[swift] Hasher initializer called with no usable return slot ({dst:#x})"
        );
        regs.x[0] = 0;
        return;
    }
    regs.x[0] = dst;
}

/// `Hasher.init()`.
pub fn s_hasher_init(env: &mut Environment, regs: &mut Regs) {
    let seed = crate::state(env).swift.execution_seed;
    return_hasher(env, regs, hasher_state(seed, None));
}

/// `Hasher.init(_seed: Int)`.
pub fn s_hasher_init_seed(env: &mut Environment, regs: &mut Regs) {
    let seed = regs.arg_int(0);
    let execution_seed = crate::state(env).swift.execution_seed;
    return_hasher(env, regs, hasher_state(execution_seed, Some(seed)));
}

/// Why `combine` lives here even though it is `@inlinable`.
///
/// Apps compiled against a newer stdlib still call the out-of-line copy when
/// they were built with `-enable-library-evolution` or when the optimizer
/// declined to inline it; both Firebase and Unity ship callers that reach
/// `libswiftCore.dylib` for it. The inlined and out-of-line forms share one
/// byte layout, so the same 72-byte block is updated either way — which also
/// means this code has to follow `SipHash.swift` exactly, because the guest
/// mixes inlined and HLE `combine` calls on the same hasher.
///
/// One SipHash-1-3 compression round (`_State._round()`).
#[inline]
fn sip_round(state: &mut [u64; 8]) {
    state[0] = state[0].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(13);
    state[1] ^= state[0];
    state[0] = state[0].rotate_left(32);
    state[2] = state[2].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(16);
    state[3] ^= state[2];
    state[0] = state[0].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(21);
    state[3] ^= state[0];
    state[2] = state[2].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(17);
    state[1] ^= state[2];
    state[2] = state[2].rotate_left(32);
}

/// `_State.compress(_:)`: XOR the message word into the state, run one round,
/// then fold it into `v0`.
#[inline]
fn compress(state: &mut [u64; 8], word: u64) {
    state[3] ^= word;
    sip_round(state);
    state[0] ^= word;
}

/// `_TailBuffer.append(_ bytes:)` for a whole word.
///
/// The buffer word keeps the running byte count in its top byte and up to
/// seven un-compressed tail bytes below it. Swift's 64-bit `append` always
/// returns a chunk to compress: for an empty tail that is the incoming word,
/// and for a partial tail it is the tail joined with the head of the new
/// word, with the spill-over bytes becoming the new tail.
#[inline]
fn tail_buffer_append(buffer: u64, bytes: u64) -> (u64, u64) {
    let buffered = (buffer >> 56) & 7;
    if buffered == 0 {
        return (buffer.wrapping_add(8u64 << 56), bytes);
    }
    let shift = buffered * 8;
    let tail = buffer & 0x00ff_ffff_ffff_ffff;
    let chunk = tail | (bytes << shift);
    let high = (((buffer >> 56).wrapping_add(8)) & 0xFF) << 56;
    let low = bytes >> (64 - shift);
    (high | low, chunk)
}

/// `Hasher.combine(_ value: UInt)` (mutating, so `self` arrives as a pointer).
pub fn s_hasher_combine(env: &mut Environment, regs: &mut Regs) {
    // A mutating method of the 72-byte Hasher receives `self` indirectly in
    // x20 (swiftself) and its argument in x0. Keep the old "hasher in x0,
    // value in x1" form as a fallback for callers/tests that use it.
    let (hasher, value) = if hasher_writable(env, regs.x[20]) {
        (regs.x[20], regs.x[0])
    } else {
        (regs.x[0], regs.arg_int(1))
    };
    if !hasher_writable(env, hasher) {
        i2d64_log::log_warn!(
            "[swift] Hasher.combine called without a writable hasher ({hasher:#x})"
        );
        return;
    }
    let mut state = [0u64; 8];
    for (index, word) in state.iter_mut().enumerate() {
        *word = unsafe { crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8) };
    }
    let buffer = unsafe { crate::guest_read_u64(hasher) };
    let (buffer, chunk) = tail_buffer_append(buffer, value);
    compress(&mut state, chunk);
    unsafe {
        crate::guest_write_u64(hasher, buffer);
        for (index, word) in state.iter().enumerate() {
            crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word);
        }
    }
}

/// `Swift.Hasher.finalize() -> Int`.
///
/// finalize is just as frozen as `combine`: the buffered tail and the total
/// byte count are compressed one last time, the domain-separation byte is
/// folded in, three more rounds run, and the four state words are xored.
pub fn s_hasher_finalize(env: &mut Environment, regs: &mut Regs) {
    // `finalize()` is mutating: self (the 72-byte Hasher) is in x20. Fall
    // back to x0 for the older calling form.
    let hasher = if hasher_writable(env, regs.x[20]) {
        regs.x[20]
    } else {
        regs.x[0]
    };
    if !hasher_writable(env, hasher) {
        i2d64_log::log_warn!(
            "[swift] Hasher.finalize called without a readable hasher ({hasher:#x})"
        );
        regs.set_ret_int(0);
        return;
    }
    let mut state = [0u64; 8];
    for (index, word) in state.iter_mut().enumerate() {
        *word = unsafe { crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8) };
    }
    let buffer = unsafe { crate::guest_read_u64(hasher) };
    compress(&mut state, buffer);
    state[2] ^= 0xff;
    for _ in 0..3 {
        sip_round(&mut state);
    }
    let hash = state[0] ^ state[1] ^ state[2] ^ state[3];
    regs.set_ret_int(hash);
}

/// Append raw bytes to a `Hasher` following Swift's `_TailBuffer` layout: the
/// first word holds up to seven tail bytes (little-endian) plus the running
/// byte count in its top byte; complete eight-byte words are compressed into
/// the SipHash state. `combine(_ value: UInt)` is the eight-byte case of this
/// (`value` in little-endian order).
fn hasher_append_bytes(state: &mut [u64; 8], buffer: &mut u64, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let count_before = (*buffer >> 56) as u8;
    let tail_len = (count_before & 7) as usize;
    let tail = *buffer & 0x00ff_ffff_ffff_ffff;
    let mut stream = Vec::with_capacity(tail_len + bytes.len());
    for index in 0..tail_len {
        stream.push(((tail >> (8 * index)) & 0xff) as u8);
    }
    stream.extend_from_slice(bytes);
    let mut pos = 0usize;
    while pos + 8 <= stream.len() {
        let mut word = [0u8; 8];
        word.copy_from_slice(&stream[pos..pos + 8]);
        compress(state, u64::from_le_bytes(word));
        pos += 8;
    }
    let mut new_tail = 0u64;
    for (index, byte) in stream[pos..].iter().enumerate() {
        new_tail |= u64::from(*byte) << (8 * index);
    }
    let new_count = count_before.wrapping_add(bytes.len() as u8);
    *buffer = (new_tail & 0x00ff_ffff_ffff_ffff) | (u64::from(new_count) << 56);
}

/// Read the guest `Hasher` (72-byte block), append `bytes`, and write it back.
fn hasher_append_guest_bytes(env: &Environment, hasher: GuestUSize, bytes: &[u8]) -> bool {
    if !hasher_writable(env, hasher) {
        return false;
    }
    let mut state = [0u64; 8];
    for (index, word) in state.iter_mut().enumerate() {
        *word = unsafe { crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8) };
    }
    let mut buffer = unsafe { crate::guest_read_u64(hasher) };
    hasher_append_bytes(&mut state, &mut buffer, bytes);
    unsafe {
        crate::guest_write_u64(hasher, buffer);
        for (index, word) in state.iter().enumerate() {
            crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word);
        }
    }
    true
}

/// SipHash of a Swift String at a dictionary hash seed — the same value the
/// guest gets from `Hasher.init(_seed:)` + `String.hash(into:)` +
/// `Hasher.finalize()`, computed in HLE so the dictionary bridge can place the
/// key in its bucket.
fn swift_string_hash_with_seed(env: &mut Environment, text: &[u8], seed: u64) -> u64 {
    let execution_seed = crate::state(env).swift.execution_seed;
    let mut state = hasher_state(execution_seed, Some(seed));
    let mut buffer = 0u64;
    hasher_append_bytes(&mut state, &mut buffer, text);
    compress(&mut state, buffer);
    state[2] ^= 0xff;
    for _ in 0..3 {
        sip_round(&mut state);
    }
    state[0] ^ state[1] ^ state[2] ^ state[3]
}

// Register the Swift stdlib entry points this HLE implements
// (`pub fn register`, below).
// ---------------------------------------------------------------------------
// libswiftCore runtime core: object model (ARC), errors, allocation, once,
// metadata lookup. Newer 64-bit iOS games link libswiftCore and exercise
// this surface on every launch; the mangled names come from the Swift ABI
// (include/swift/ABI/Metadata.h + ErrorTypeABI.h).
//
// Heap-object layout (LP64): { Metadata *metadata @0; refCounts @8 } where
// refCounts = { int32 strong; int32 unowned }. We keep the authoritative
// counters in a host table AND mirror them into the object header so guest
// code that inspects either sees a consistent count.
// ---------------------------------------------------------------------------

fn arc_counts() -> &'static std::sync::Mutex<std::collections::HashMap<u64, (i64, i64)>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<u64, (i64, i64)>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Stable dummy metadata / witness pointers per mangled name (metadata is
/// opaque to the guest as long as identity is stable).
fn symbol_table() -> &'static std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>> {
    static TABLE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<Vec<u8>, u64>>> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn dummy_for(name: &[u8]) -> u64 {
    let mut t = symbol_table().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = t.get(name) {
        return *v;
    }
    // Real zeroed guest block: the guest reads metadata kinds/fields and
    // code must be able to take addresses of witness tables.
    let blk = i2d64_core::memory::guest_malloc(64u64).to_bits();
    let addr = if blk != 0 {
        unsafe { crate::guest_zero(blk, 64) };
        blk
    } else {
        0x1300_0000_0000u64 + t.len() as u64 * 0x1000
    };
    t.insert(name.to_vec(), addr);
    addr
}

/// `(type, protocol) -> witness table` recorded from `swift_getWitnessTable`
/// calls; `swift_conformsToProtocol` answers from here instead of always nil.
fn conformances() -> &'static std::sync::Mutex<std::collections::HashMap<(u64, u64), u64>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(u64, u64), u64>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn arc_bump(obj: u64, strong: i64, unowned: i64) -> (i64, i64) {
    let mut t = arc_counts().lock().unwrap_or_else(|e| e.into_inner());
    let e = t.entry(obj).or_insert((1, 1));
    e.0 += strong;
    e.1 += unowned;
    let out = *e;
    unsafe {
        crate::guest_write_u32(obj + 8, out.0.max(0) as u32);
        crate::guest_write_u32(obj + 12, out.1.max(0) as u32);
    }
    out
}

/// `swift_allocObject(Metadata *type, size_t size, size_t alignMask)`
pub fn s_swift_alloc_object(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let size = (regs.arg_int(1) as usize).max(16).min(64 * 1024 * 1024);
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr == 0 {
        regs.set_ret_int(0);
        return;
    }
    unsafe {
        crate::guest_zero(ptr, size);
        crate::guest_write_u64(ptr, ty);
        crate::guest_write_u32(ptr + 8, 1); // strong
        crate::guest_write_u32(ptr + 12, 1); // unowned
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(ptr, (1, 1));
    regs.set_ret_int(ptr);
}

fn swift_retain_impl(regs: &mut Regs, n: i64) {
    let obj = regs.arg_int(0);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    arc_bump(obj, n, 0);
    regs.set_ret_int(obj);
}

fn swift_release_impl(regs: &mut Regs, n: i64) {
    let obj = regs.arg_int(0);
    if obj == 0 {
        regs.set_ret_int(0);
        return;
    }
    let (strong, _) = arc_bump(obj, -n, 0);
    if strong <= 0 {
        // Object is dead. Deinit dispatch needs the metadata vtable walk;
        // leaving the allocation in place is leak-safe and never UAFs.
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&obj);
    }
    regs.set_ret_int(obj);
}

pub fn s_swift_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}
pub fn s_swift_unknown_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_unknown_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_unknown_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_unknown_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}

/// Native Swift bridge objects (String/Array/Dictionary buffers) carry a
/// refcounted header too; same accounting, separate entry.
pub fn s_swift_bridge_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_bridge_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_retain_impl(regs, n);
}
pub fn s_swift_bridge_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}
pub fn s_swift_bridge_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    swift_release_impl(regs, n);
}

pub fn s_swift_unowned_retain(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, 1);
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_release(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        let (strong, unowned) = arc_bump(obj, 0, -1);
        if strong <= 0 && unowned <= 0 {
            arc_counts()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&obj);
        }
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_retain_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, n);
    }
    regs.set_ret_int(obj);
}
pub fn s_swift_unowned_release_n(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(1).max(1) as i64;
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_bump(obj, 0, -n);
    }
    regs.set_ret_int(obj);
}

/// `swift_allocError(Metadata *type, WitnessTable *conformance, uint32_t flags)`
/// -> x0 = error box (thrown value), x1 = payload storage inside the box.
pub fn s_swift_alloc_error(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let box_ptr = i2d64_core::memory::guest_malloc(256u64).to_bits();
    if box_ptr == 0 {
        regs.set_ret_int(0);
        regs.x[1] = 0;
        return;
    }
    unsafe {
        crate::guest_zero(box_ptr, 256);
        crate::guest_write_u64(box_ptr, ty);
        crate::guest_write_u32(box_ptr + 8, 1);
        crate::guest_write_u32(box_ptr + 12, 1);
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(box_ptr, (1, 1));
    regs.set_ret_int(box_ptr);
    regs.x[1] = box_ptr + 16;
}

/// `swift_willThrow(SwiftError *error)`: Swift throws are error RETURNS
/// (the caller's compiled code sets the error register and returns), so
/// this only records the box for diagnostics - no unwinding needed.
pub fn s_swift_will_throw(env: &mut Environment, regs: &mut Regs) {
    let err = regs.arg_int(0);
    i2d64_log::log_warn!("swift_willThrow({err:#x}) - guest error return in flight");
    let _ = env;
    regs.set_ret_int(err);
}

pub fn s_swift_error_retain(_env: &mut Environment, regs: &mut Regs) {
    swift_retain_impl(regs, 1);
}
pub fn s_swift_error_release(_env: &mut Environment, regs: &mut Regs) {
    swift_release_impl(regs, 1);
}

/// `swift_slowAlloc(size, align)` / `swift_slowDealloc(ptr, size, align)`.
pub fn s_swift_slow_alloc(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0).max(1) as usize;
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr != 0 {
        unsafe { crate::guest_zero(ptr, size) };
    }
    regs.set_ret_int(ptr);
}

pub fn s_swift_slow_dealloc(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

/// `swift_task_alloc(size)` / `swift_task_dealloc(ptr, size)` - task-local
/// scratch; plain allocation is equivalent (guest stacks own lifetimes).
pub fn s_swift_task_alloc(_env: &mut Environment, regs: &mut Regs) {
    let size = regs.arg_int(0).max(1) as usize;
    let ptr = i2d64_core::memory::guest_malloc(size as u64).to_bits();
    if ptr != 0 {
        unsafe { crate::guest_zero(ptr, size) };
    }
    regs.set_ret_int(ptr);
}

pub fn s_swift_task_dealloc(_env: &mut Environment, regs: &mut Regs) {
    let ptr = regs.arg_int(0);
    if ptr != 0 {
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(ptr));
    }
    regs.set_ret_int(0);
}

/// `swift_once(intptr_t *predicate, void (*fn)(void *), void *context)`:
/// run the initializer exactly once (mirrors dispatch_once semantics).
pub fn s_swift_once(env: &mut Environment, regs: &mut Regs) {
    let predicate = regs.arg_int(0);
    let fn_ptr = regs.arg_int(1);
    let ctx = regs.arg_int(2);
    if predicate == 0 {
        regs.set_ret_int(0);
        return;
    }
    let done = unsafe { crate::guest_read_u64(predicate) };
    if done != 0 {
        regs.set_ret_int(0);
        return;
    }
    unsafe { crate::guest_write_u64(predicate, 1) };
    if fn_ptr >= 0x10000 {
        let mut call = Regs::new();
        call.x[0] = ctx;
        let stack_top = env.threads.current_stack_top();
        let _ = i2d64_core::abi::call_guest_function(env, fn_ptr, &mut call, &[], stack_top);
    }
    regs.set_ret_int(0);
}

/// `swift_getTypeByMangledName*`: mangled type names map to stable dummy
/// metadata blocks (cached per name - identity is what the guest needs).
pub fn s_swift_type_by_name(_env: &mut Environment, regs: &mut Regs) {
    let name_ptr = regs.arg_int(0);
    let name_len = regs.arg_int(1) as usize;
    let key = if name_ptr != 0 && name_len > 0 && name_len < 1024 {
        unsafe { crate::guest_read(name_ptr, name_len) }
    } else if name_ptr != 0 {
        unsafe { crate::guest_string(name_ptr) }
            .map(String::into_bytes)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_checkMetadataState(request, type)` -> (type, complete state).
pub fn s_swift_check_metadata(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(1);
    regs.x[0] = ty;
    regs.x[1] = 0; // MetadataState::complete
}

/// `swift_conformsToProtocol(type, protocol)` -> witness table or null.
/// Answers from the conformances recorded by `swift_getWitnessTable` (the
/// runtime emits one call per conformance at startup).
pub fn s_swift_conforms_to_protocol(_env: &mut Environment, regs: &mut Regs) {
    let key = (regs.arg_int(0), regs.arg_int(1));
    let witness = conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .copied()
        .unwrap_or(0);
    regs.set_ret_int(witness);
}

/// `swift_getWitnessTable(...)` -> stable dummy witness per conformance.
pub fn s_swift_get_witness_table(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let proto = regs.arg_int(1);
    let key = format!("w:{ty:#x}:{proto:#x}").into_bytes();
    let witness = dummy_for(&key);
    conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((ty, proto), witness);
    regs.set_ret_int(witness);
}

/// `swift_allocBox(type)` -> (box, projected value); `swift_projectBox` /
/// `swift_deallocBox` manage the same layout: {metadata, refcount, value}.
pub fn s_swift_alloc_box(_env: &mut Environment, regs: &mut Regs) {
    let ty = regs.arg_int(0);
    let box_ptr = i2d64_core::memory::guest_malloc(256u64).to_bits();
    if box_ptr == 0 {
        regs.set_ret_int(0);
        regs.x[1] = 0;
        return;
    }
    unsafe {
        crate::guest_zero(box_ptr, 256);
        crate::guest_write_u64(box_ptr, ty);
        crate::guest_write_u32(box_ptr + 8, 1);
        crate::guest_write_u32(box_ptr + 12, 1);
    }
    regs.set_ret_int(box_ptr);
    regs.x[1] = box_ptr + 16;
}

pub fn s_swift_project_box(_env: &mut Environment, regs: &mut Regs) {
    let box_ptr = regs.arg_int(0);
    regs.set_ret_int(if box_ptr != 0 { box_ptr + 16 } else { 0 });
}

pub fn s_swift_dealloc_box(_env: &mut Environment, regs: &mut Regs) {
    let box_ptr = regs.arg_int(0);
    if box_ptr != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&box_ptr);
    }
    regs.set_ret_int(0);
}


// ---------------------------------------------------------------------------
// Additional runtime entry points (casts, enums, metadata, exclusivity).
// ---------------------------------------------------------------------------

/// `swift_dynamicCast(dest, src, srcType, destType, flags)` -> Bool.
/// Same-type (name identity) copies the object pointer; everything else
/// leaves dest zeroed and reports failure.
pub fn s_swift_dynamic_cast(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let src = regs.arg_int(1);
    let src_ty = regs.arg_int(2);
    let dst_ty = regs.arg_int(3);
    let same = src_ty == dst_ty
        || (src_ty != 0
            && dst_ty != 0
            && unsafe { crate::dispatch_pthread::rtti_names_equal_pub(src_ty, dst_ty) });
    if same && dest != 0 {
        let v = unsafe { crate::guest_read_u64(src) };
        unsafe { crate::guest_write_u64(dest, v) };
        regs.set_ret_int(1);
    } else {
        if dest != 0 {
            unsafe { crate::guest_write_u64(dest, 0) };
        }
        regs.set_ret_int(0);
    }
}

/// `swift_dynamicCastClass(obj, destType)` -> obj or nil. Classes always
/// answer the object: the guest's type tables are opaque here and games
/// use this for upcasts far more than for downcast failures.
pub fn s_swift_dynamic_cast_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_dynamic_cast_unknown_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

/// `swift_dynamicCastObjCClass(obj, destType)` - bridged object passthrough.
pub fn s_swift_dynamic_cast_objc_class(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_dynamic_cast_objc_class_unconditional(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

/// Metatype casts are identity on the metadata pointer.
pub fn s_swift_dynamic_cast_metatype(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

pub fn s_swift_dynamic_cast_metatype_unconditional(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

/// `swift_getEnumCaseMultiPayload(value, enumType)` / `swift_storeEnumTagMultiPayload(value, which, enumType)`:
/// the tag lives in the value's first word for the multi-payload layout.
pub fn s_swift_get_enum_case_multi(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let tag = if value != 0 {
        unsafe { crate::guest_read_u32(value) as u64 }
    } else {
        0
    };
    regs.set_ret_int(tag);
}

pub fn s_swift_store_enum_tag_multi(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let which = regs.arg_int(1);
    if value != 0 {
        unsafe { crate::guest_write_u32(value, which as u32) };
    }
    regs.set_ret_int(0);
}

/// `swift_getEnumTagSinglePayload(value, emptyCases, enumType)` - the tag
/// is stored in the word at the end of the fixed layout when it is present;
/// with no metadata layout knowledge the first word is the tag carrier.
pub fn s_swift_get_enum_tag_single(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let tag = if value != 0 {
        unsafe { crate::guest_read_u32(value) as u64 }
    } else {
        0
    };
    regs.set_ret_int(tag);
}

pub fn s_swift_store_enum_tag_single(_env: &mut Environment, regs: &mut Regs) {
    let value = regs.arg_int(0);
    let which = regs.arg_int(1);
    if value != 0 {
        unsafe { crate::guest_write_u32(value, which as u32) };
    }
    regs.set_ret_int(0);
}

/// `swift_getTupleTypeMetadata*(...)` - stable metadata per shape.
pub fn s_swift_get_tuple_metadata(_env: &mut Environment, regs: &mut Regs) {
    let n = regs.arg_int(0).min(8) as usize;
    let mut key = b"tuple:".to_vec();
    for i in 0..n {
        key.extend_from_slice(&regs.arg_int(1 + i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getTupleTypeMetadata2/3` - arity in the fixed signature.
pub fn s_swift_get_tuple_metadata2(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"tuple2:".to_vec();
    key.extend_from_slice(&regs.arg_int(0).to_le_bytes());
    key.extend_from_slice(&regs.arg_int(1).to_le_bytes());
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_tuple_metadata3(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"tuple3:".to_vec();
    for i in 0..3 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getFunctionTypeMetadata*(...)` / `swift_getGenericMetadata(...)`.
pub fn s_swift_get_function_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"fn:".to_vec();
    for i in 0..6 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_generic_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"gen:".to_vec();
    for i in 0..4 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getSingletonMetadata` / `swift_getForeignTypeMetadata`.
pub fn s_swift_get_singleton_metadata(_env: &mut Environment, regs: &mut Regs) {
    let key = format!("sing:{:#x}", regs.arg_int(0)).into_bytes();
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_foreign_metadata(_env: &mut Environment, regs: &mut Regs) {
    let key = format!("foreign:{:#x}", regs.arg_int(0)).into_bytes();
    regs.set_ret_int(dummy_for(&key));
}

/// `swift_getAssociatedTypeWitness` / `swift_getAssociatedConformanceWitness`.
pub fn s_swift_get_associated_type_witness(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"assoc:".to_vec();
    for i in 0..5 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_associated_conformance_witness(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"assocc:".to_vec();
    for i in 0..5 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    let w = dummy_for(&key);
    conformances()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((regs.arg_int(0), regs.arg_int(1)), w);
    regs.set_ret_int(w);
}

/// `swift_getOpaqueTypeMetadata` / `swift_getOpaqueTypeConformance`.
pub fn s_swift_get_opaque_metadata(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"opaque:".to_vec();
    for i in 0..4 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

pub fn s_swift_get_opaque_conformance(_env: &mut Environment, regs: &mut Regs) {
    let mut key = b"opaquec:".to_vec();
    for i in 0..3 {
        key.extend_from_slice(&regs.arg_int(i).to_le_bytes());
    }
    regs.set_ret_int(dummy_for(&key));
}

/// Objective-C class bridging is identity in this runtime.
pub fn s_swift_get_objc_class_metadata(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_get_objc_class_from_metadata(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_get_objc_class_from_object(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(0));
}

pub fn s_swift_conforms_to_protocol2(_env: &mut Environment, regs: &mut Regs) {
    s_swift_conforms_to_protocol(_env, regs);
}

/// Inline reference-count bits, 64-bit Swift layout (RefCount.h):
/// bit 0 PureSwiftDealloc, bits 1..31 unowned count, bit 32 IsDeiniting,
/// bits 33..62 strong-extra count, bit 63 UseSlowRC. The physical strong
/// count is the extra count + 1.
const SWIFT_RC_PURE_SWIFT_DEALLOC: u64 = 1;
const SWIFT_RC_IS_DEINITING: u64 = 1 << 32;
const SWIFT_RC_STRONG_MASK: u64 = 0x7fff_fffe_0000_0000;
const SWIFT_RC_USE_SLOW_RC: u64 = 1 << 63;
/// `RefCountBits(strongExtra: 0, unowned: 2)` — `initForNotFreeing()`, what
/// `swift_initStackObject` writes: the extra unowned reference keeps the
/// final release from freeing stack memory.
const SWIFT_STACK_OBJECT_REFCOUNT: u64 = SWIFT_RC_PURE_SWIFT_DEALLOC | (2 << 1);
/// `RefCountBits::immortalBits()` — what `swift_initStaticObject` writes.
const SWIFT_IMMORTAL_REFCOUNT: u64 = (2 << 33) | 0xffff_ffff | SWIFT_RC_USE_SLOW_RC;

/// `swift_initStaticObject(metadata, object)`: write the header of a
/// statically-allocated object (immortal refcounts).
pub fn s_swift_init_static_object(_env: &mut Environment, regs: &mut Regs) {
    let metadata = regs.arg_int(0);
    let obj = regs.arg_int(1);
    if obj != 0 {
        // SAFETY: the caller supplies storage for a HeapObject header.
        unsafe {
            crate::guest_write_u64(obj, metadata);
            crate::guest_write_u64(obj + 8, SWIFT_IMMORTAL_REFCOUNT);
        }
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(obj, (1, 1));
    }
    regs.set_ret_int(obj);
}

/// `swift_initStackObject(metadata, object)`: write the header of a
/// stack-promoted object (`initForNotFreeing` refcounts).
pub fn s_swift_init_stack_object(_env: &mut Environment, regs: &mut Regs) {
    let metadata = regs.arg_int(0);
    let obj = regs.arg_int(1);
    if obj != 0 {
        // SAFETY: the caller supplies storage for a HeapObject header.
        unsafe {
            crate::guest_write_u64(obj, metadata);
            crate::guest_write_u64(obj + 8, SWIFT_STACK_OBJECT_REFCOUNT);
        }
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(obj, (1, 2));
    }
    regs.set_ret_int(obj);
}

/// `swift_setDeallocating(object)`: begin deinitialization of an object whose
/// last strong reference is gone. This is `decrementFromOneNonAtomic`: the
/// strong-extra count is cleared and `IsDeiniting` is set. Immortal objects
/// and objects with a side table (not modelled here) are left alone.
pub fn s_swift_set_deallocating(_env: &mut Environment, regs: &mut Regs) {
    let object = regs.arg_int(0);
    if object != 0 {
        if let Some(bits) = swift_read_u64(object + 8) {
            let immortal = (bits & 0xffff_ffff) == 0xffff_ffff && bits & SWIFT_RC_USE_SLOW_RC != 0;
            let has_side_table = bits & SWIFT_RC_USE_SLOW_RC != 0 && !immortal;
            if !immortal && !has_side_table {
                let new_bits = (bits & !SWIFT_RC_STRONG_MASK) | SWIFT_RC_IS_DEINITING;
                // SAFETY: the object header was readable, and the refcount
                // word is writable for any live HeapObject.
                unsafe { crate::guest_write_u64(object + 8, new_bits) };
            }
        }
    }
    regs.set_ret_int(0);
}

/// `swift_deallocClassInstance` / `swift_deallocPartialClassObject`.
pub fn s_swift_dealloc_class_instance(_env: &mut Environment, regs: &mut Regs) {
    let obj = regs.arg_int(0);
    if obj != 0 {
        arc_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&obj);
        i2d64_core::memory::guest_free(i2d64_core::mem::MutVoidPtr::from_bits(obj));
    }
    regs.set_ret_int(0);
}

pub fn s_swift_dealloc_partial_class_object(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// Exclusivity checks are advisory: report and continue (no enforcement).
pub fn s_swift_begin_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

pub fn s_swift_end_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_swift_modify_access(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(regs.arg_int(1));
}

/// `swift_arrayInitWithCopy(dest, src, count, type)` / the Take variants.
/// Element size is unknown for opaque metadata here; 8 bytes per element
/// matches reference and pointer payloads (the common array shapes).
pub fn s_swift_array_init_copy(_env: &mut Environment, regs: &mut Regs) {
    let dest = regs.arg_int(0);
    let src = regs.arg_int(1);
    let count = regs.arg_int(2).min(1 << 20);
    if dest == 0 || src == 0 || count == 0 {
        regs.set_ret_int(dest);
        return;
    }
    let bytes = (count * 8) as usize;
    let data = unsafe { crate::guest_read(src, bytes) };
    unsafe { crate::guest_write(dest, &data) };
    regs.set_ret_int(dest);
}

pub fn s_swift_array_init_take(_env: &mut Environment, regs: &mut Regs) {
    s_swift_array_init_copy(_env, regs);
}

/// Value-witness table offsets used by the array runtime (64-bit ABI).
const SWIFT_VWT_DESTROY_OFFSET: GuestUSize = 0x08;
const SWIFT_VWT_STRIDE_OFFSET: GuestUSize = 0x48;
const SWIFT_VWT_FLAGS_OFFSET: GuestUSize = 0x50;
/// `ValueWitnessFlags::IsNonPOD` (set means the type needs destruction).
const SWIFT_VWT_IS_NON_POD: u32 = 0x0001_0000;

/// Is a value witness table's `flags` word for a POD type? The flag has
/// inverted polarity: `IsNonPOD` set means destruction is required.
fn swift_vwt_is_pod(flags: u32) -> bool {
    flags & SWIFT_VWT_IS_NON_POD == 0
}

/// How `swift_arrayDestroy` should destroy elements of a type.
enum SwiftElementDestroy {
    /// POD: elements hold no references and need no destruction.
    Pod,
    /// Call the metadata's `destroy` witness for each element.
    Witness {
        function: GuestUSize,
        stride: GuestUSize,
    },
    /// The metadata is an HLE dummy block or a missing-symbol trampoline
    /// (stdlib metadata is not materialized here), so the real witness
    /// cannot be read.
    Unavailable,
}

/// Resolve the element type's value witness table.
fn swift_element_destroy(env: &Environment, element_type: GuestUSize) -> SwiftElementDestroy {
    if element_type < 0x1000
        || env.host_stub_index(element_type).is_some()
        || !env.memory.is_mapped(element_type - 8, 16)
    {
        return SwiftElementDestroy::Unavailable;
    }
    // SAFETY: the mapped range covers metadata[-1] (the VWT pointer) and the
    // metadata word itself.
    let vwt = unsafe { crate::guest_read_u64(element_type - 8) };
    if vwt == 0 || env.host_stub_index(vwt).is_some() || env.memory.region_containing(vwt).is_none()
    {
        return SwiftElementDestroy::Unavailable;
    }
    // SAFETY: the VWT lives in guest memory; read the layout words.
    let flags = unsafe { crate::guest_read_u32(vwt + SWIFT_VWT_FLAGS_OFFSET) };
    if swift_vwt_is_pod(flags) {
        return SwiftElementDestroy::Pod;
    }
    let function = unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_DESTROY_OFFSET) };
    if function < 0x10000 || env.host_stub_index(function).is_some() {
        return SwiftElementDestroy::Unavailable;
    }
    let executable = env
        .memory
        .region_containing(function)
        .is_some_and(|region| region.prot & i2d64_core::memory::PROT_EXEC != 0);
    if !executable {
        return SwiftElementDestroy::Unavailable;
    }
    let stride = unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_STRIDE_OFFSET) };
    if stride == 0 || stride > 1 << 24 {
        return SwiftElementDestroy::Unavailable;
    }
    SwiftElementDestroy::Witness { function, stride }
}

/// `swift_arrayDestroy(begin, count, elementType)`: destroy `count` values of
/// the element type starting at `begin`.
///
/// The runtime reads the element metadata's value witness table and calls its
/// `destroy` witness per element (POD types need nothing). The element
/// metadata of a stdlib type is a missing-symbol trampoline in an HLE session
/// and cannot be walked. Since `swift_release` / `swift_bridgeObjectRelease`
/// are no-ops here, skipping destruction of such elements leaks rather than
/// corrupts, consistent with the rest of the ARC emulation.
pub fn s_swift_array_destroy(env: &mut Environment, regs: &mut Regs) {
    let begin = regs.arg_int(0);
    let count = regs.arg_int(1);
    let element_type = regs.arg_int(2);
    if begin != 0 && count != 0 {
        match swift_element_destroy(env, element_type) {
            SwiftElementDestroy::Pod => {}
            SwiftElementDestroy::Witness { function, stride } => {
                let stack_top = env.threads.current_stack_top();
                for index in 0..count {
                    let element = begin.wrapping_add(index.wrapping_mul(stride));
                    let mut call = Regs::new();
                    // `destroy(T *object, witness_t *self)`.
                    call.x[0] = element;
                    call.x[1] = element_type;
                    if i2d64_core::abi::call_guest_function(env, function, &mut call, &[], stack_top)
                        .is_err()
                    {
                        break;
                    }
                }
            }
            SwiftElementDestroy::Unavailable => i2d64_log::log_once!(
                "[swift] swift_arrayDestroy: element metadata {element_type:#x} is not a materialized Swift metadata record; skipping element destruction"
            ),
        }
    }
    regs.set_ret_int(0);
}

// ---------------------------------------------------------------------------
// Swift String / Array value layout.
//
// libswiftCore and the Swift Foundation overlay are routed to HLE, so an
// entry point such as `StringProtocol.components(separatedBy:)` has to be
// answered here. Its arguments and result are real Swift values whose layout
// the app's inlined stdlib code also reads, so the emulation has to produce
// values that are valid to native Swift code, not opaque HLE handles.
//
// `String` is a 16-byte `_StringObject` (`_countAndFlagsBits`, `_object`,
// see stdlib/public/core/StringObject.swift). Small strings (<= 15 UTF-8
// code units) keep the bytes inline and put a `0xE0|count` (ASCII) or
// `0xA0|count` discriminator in the top byte of the second word; large
// strings store the count and flags in the first word and a discriminated
// pointer in the second. An *immortal*, tail-allocated string (the form
// string literals use) points `nativeBias` (32) bytes before its
// NUL-terminated UTF-8 bytes and needs no reference-count traffic, which
// makes it the natural representation for strings produced by HLE.
//
// `Array<Element>` is a single pointer to `_ContiguousArrayStorage<Element>`
// (frozen layout): class header (isa + inline refcount word), then the
// `_ArrayBody` (count at +16, `(capacity << 1) | isBridgedVerbatim` at +24),
// then the elements at +32.
// ---------------------------------------------------------------------------

/// Inline capacity of a 64-bit small string.
const SWIFT_SMALL_STRING_CAPACITY: usize = 15;
/// `nativeBias` for tail-allocated large strings.
const SWIFT_STRING_NATIVE_BIAS: GuestUSize = 32;
/// `_StringObject` discriminator bits in the second word (`_object`).
const SWIFT_OBJECT_IS_IMMORTAL: u64 = 0x8000_0000_0000_0000;
const SWIFT_OBJECT_IS_COCOA: u64 = 0x4000_0000_0000_0000;
const SWIFT_OBJECT_IS_SMALL: u64 = 0x2000_0000_0000_0000;
const SWIFT_OBJECT_IS_FOREIGN: u64 = 0x1000_0000_0000_0000;
const SWIFT_OBJECT_ADDRESS_MASK: u64 = 0x0fff_ffff_ffff_ffff;
/// `_StringObject.CountAndFlags` bits in the first word.
const SWIFT_FLAGS_IS_ASCII: u64 = 0x8000_0000_0000_0000;
const SWIFT_FLAGS_IS_NFC: u64 = 0x4000_0000_0000_0000;
const SWIFT_FLAGS_IS_TAIL_ALLOCATED: u64 = 0x1000_0000_0000_0000;
const SWIFT_FLAGS_COUNT_MASK: u64 = 0x0000_ffff_ffff_ffff;
/// Upper bound on a trusted `String.count` while reading. Real path strings
/// are tiny; a larger count means the value was not a `String` after all.
const SWIFT_STRING_MAX_BYTES: usize = 1 << 24;
/// Lower bound on a trusted String payload address. Guest images, stacks and
/// the host heap all live far above this; low values are far more likely to
/// be a misread `String.Index` than a real pointer.
const SWIFT_STRING_MIN_ADDRESS: GuestUSize = 0x1000_0000;

/// `_ContiguousArrayStorage` class-object header: metadata + refcounts.
const SWIFT_ARRAY_HEADER_SIZE: GuestUSize = 32;
/// `Array<String>` stores `String` (two words) per element.
const SWIFT_ARRAY_STRING_STRIDE: GuestUSize = 16;
/// A fresh inline refcount word: strong-extra 0 (one strong reference),
/// unowned 1, `PureSwiftDealloc` clear (the storage is an Objective-C
/// visible Swift class on Darwin). This is the value `swift_allocObject`
/// writes for a brand-new class instance.
const SWIFT_FRESH_REFCOUNT: u64 = 2;

/// The address a tagged guest pointer really names. Android's heap tagger
/// keeps `0xb4` in the top byte, which the CPU ignores (TBI), while Swift's
/// `largeAddressBits` mask clears just the top nibble; stripping the whole
/// top byte makes both spellings resolve to the mapped bytes.
#[inline]
fn swift_untagged(addr: GuestUSize) -> GuestUSize {
    addr & 0x00ff_ffff_ffff_ffff
}

/// Read a pointer-sized guest word through an untagged address. Mirrors
/// [crate::guest_read_u64] but also accepts the addresses Swift derives by
/// masking (which are not 0 / 0xb4 tagged).
fn swift_read_u64(addr: GuestUSize) -> Option<u64> {
    let effective = swift_untagged(addr);
    if effective < SWIFT_STRING_MIN_ADDRESS || effective >= (1u64 << 48) {
        return None;
    }
    // SAFETY: canonical user-space address; callers only pass addresses their
    // guest Swift values point at, like the existing guest_read helpers.
    Some(unsafe { std::ptr::read_unaligned(effective as *const u64) })
}

/// Read `len` guest bytes through an untagged address.
fn swift_read_bytes(addr: GuestUSize, len: usize) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    if len > SWIFT_STRING_MAX_BYTES {
        return None;
    }
    let effective = swift_untagged(addr);
    if effective < SWIFT_STRING_MIN_ADDRESS || effective >= (1u64 << 48) {
        return None;
    }
    // SAFETY: see swift_read_u64; the length bound keeps a bogus `count`
    // from turning into an unbounded read.
    Some(unsafe { std::slice::from_raw_parts(effective as *const u8, len) }.to_vec())
}

/// Text of a lazily-bridged Cocoa string. The stored object pointer is the
/// pointer with its top nibble cleared; HLE's heap objects are Scudo-tagged,
/// so look the object up under both spellings.
fn swift_bridged_string(env: &mut Environment, bits: GuestUSize) -> Option<String> {
    let plain = bits & 0x00ff_ffff_ffff_ffff;
    let candidates = [
        bits,
        plain,
        bits | 0xb400_0000_0000_0000,
        plain | 0xb400_0000_0000_0000,
    ];
    let objc = &mut crate::state(env).objc;
    for candidate in candidates {
        if let Some(text) = objc.read_nsstring(candidate) {
            return Some(text);
        }
    }
    None
}

/// Decode a Swift `String` value at `value` into its UTF-8 code units.
/// Handles small strings, tail-allocated large strings (immortal literals and
/// native mortal storage) and bridged Cocoa strings. Shared (non-Cocoa)
/// storage and foreign UTF-8 forms are reported, not guessed at.
pub(crate) fn read_swift_string(env: &mut Environment, value: GuestUSize) -> Option<Vec<u8>> {
    if value == 0 {
        return None;
    }
    let count_and_flags = swift_read_u64(value)?;
    let object = swift_read_u64(value + 8)?;
    swift_string_contents(env, count_and_flags, object)
}

/// Decode the UTF-8 code units of a `String` value from its two words.
fn swift_string_contents(
    env: &mut Environment,
    count_and_flags: u64,
    object: u64,
) -> Option<Vec<u8>> {
    if object & SWIFT_OBJECT_IS_SMALL != 0 {
        let count = ((object >> 56) & 0x0f) as usize;
        let mut inline = [0u8; 16];
        inline[..8].copy_from_slice(&count_and_flags.to_le_bytes());
        inline[8..].copy_from_slice(&object.to_le_bytes());
        return Some(inline[..count.min(SWIFT_SMALL_STRING_CAPACITY)].to_vec());
    }
    if object & SWIFT_OBJECT_IS_COCOA != 0 {
        let object_bits = object & SWIFT_OBJECT_ADDRESS_MASK;
        return swift_bridged_string(env, object_bits).map(String::into_bytes);
    }
    if object & SWIFT_OBJECT_IS_FOREIGN != 0 {
        i2d64_log::log_warn!(
            "[swift] String value ({count_and_flags:#x}/{object:#x}) uses foreign UTF-16 storage; not modelled"
        );
        return None;
    }
    let count = (count_and_flags & SWIFT_FLAGS_COUNT_MASK) as usize;
    if count > SWIFT_STRING_MAX_BYTES {
        return None;
    }
    if count_and_flags & SWIFT_FLAGS_IS_TAIL_ALLOCATED == 0 {
        i2d64_log::log_warn!(
            "[swift] String value ({count_and_flags:#x}/{object:#x}) uses shared storage; not modelled"
        );
        return None;
    }
    let base = object & SWIFT_OBJECT_ADDRESS_MASK;
    if base < SWIFT_STRING_NATIVE_BIAS {
        return None;
    }
    swift_read_bytes(base + SWIFT_STRING_NATIVE_BIAS, count)
}

/// Encode `text` as a Swift `String` value (two words). Short strings use the
/// inline small form; longer ones become an immortal, tail-allocated string
/// whose bytes are NUL-terminated in a fresh guest allocation. Immortal
/// strings are never retained or released, so no refcount has to be kept.
fn swift_string_words(text: &[u8]) -> Option<[u64; 2]> {
    let is_ascii = text.iter().all(|byte| *byte < 0x80);
    if text.len() <= SWIFT_SMALL_STRING_CAPACITY {
        let mut inline = [0u8; 16];
        inline[..text.len()].copy_from_slice(text);
        inline[15] = (if is_ascii { 0xe0 } else { 0xa0 }) | text.len() as u8;
        let word0 = u64::from_le_bytes(inline[..8].try_into().ok()?);
        let word1 = u64::from_le_bytes(inline[8..].try_into().ok()?);
        return Some([word0, word1]);
    }
    let data = i2d64_core::memory::guest_malloc(text.len() as GuestUSize + 1).to_bits();
    if data == 0 {
        return None;
    }
    let effective = swift_untagged(data);
    // SAFETY: fresh allocation of exactly text.len() + 1 bytes.
    unsafe {
        crate::guest_write(effective, text);
        crate::guest_write(effective + text.len() as GuestUSize, &[0u8]);
    }
    if effective < SWIFT_STRING_NATIVE_BIAS {
        return None;
    }
    let mut flags = SWIFT_FLAGS_IS_TAIL_ALLOCATED | (text.len() as u64);
    if is_ascii {
        flags |= SWIFT_FLAGS_IS_ASCII | SWIFT_FLAGS_IS_NFC;
    }
    let object = ((effective - SWIFT_STRING_NATIVE_BIAS) & SWIFT_OBJECT_ADDRESS_MASK)
        | SWIFT_OBJECT_IS_IMMORTAL;
    Some([flags, object])
}

/// Build a `[String]` value from pre-encoded string words: a fresh
/// `_ContiguousArrayStorage<String>` with the frozen header and the elements
/// at +32. The class metadata word is a stable dummy block; nothing the
/// inlined `Array` code touches for reading (count, elements, refcounts)
/// depends on it.
fn swift_string_array(words: &[[u64; 2]]) -> Option<GuestUSize> {
    let count = words.len() as GuestUSize;
    let size = SWIFT_ARRAY_HEADER_SIZE + count * SWIFT_ARRAY_STRING_STRIDE;
    let storage = i2d64_core::memory::guest_malloc(size).to_bits();
    if storage == 0 {
        return None;
    }
    let base = swift_untagged(storage);
    let metadata = dummy_for(b"__ContiguousArrayStorage<String>");
    // SAFETY: fresh allocation of `size` bytes.
    unsafe {
        crate::guest_write_u64(base, metadata);
        crate::guest_write_u64(base + 8, SWIFT_FRESH_REFCOUNT);
        crate::guest_write_u64(base + 16, count);
        // _ArrayBody: capacity is stored as (capacity << 1) | isBridgedVerbatim.
        crate::guest_write_u64(base + 24, count << 1);
        for (index, element) in words.iter().enumerate() {
            let at =
                base + SWIFT_ARRAY_HEADER_SIZE + index as GuestUSize * SWIFT_ARRAY_STRING_STRIDE;
            crate::guest_write_u64(at, element[0]);
            crate::guest_write_u64(at + 8, element[1]);
        }
    }
    Some(storage)
}

/// Split `text` on every non-overlapping occurrence of `separator`, keeping
/// empty components (leading, trailing and between adjacent separators), the
/// way `NSString.componentsSeparatedByString:` and the Foundation overlay do.
fn split_on_separator<'a>(text: &'a [u8], separator: &[u8]) -> Vec<&'a [u8]> {
    if separator.is_empty() {
        return vec![text];
    }
    let mut components = Vec::new();
    let mut start = 0usize;
    let mut cursor = 0usize;
    while cursor + separator.len() <= text.len() {
        if &text[cursor..cursor + separator.len()] == separator {
            components.push(&text[start..cursor]);
            cursor += separator.len();
            start = cursor;
        } else {
            cursor += 1;
        }
    }
    components.push(&text[start..]);
    components
}

/// `(extension in Foundation): Swift.StringProtocol.components<A where A: Swift.StringProtocol>(separatedBy: A) -> [Swift.String]`.
///
/// Swift's generic-parameter calling convention (IRGen
/// `SignatureExpansion::expandParameters`) passes the explicit parameters
/// first, then the implicit generic arguments (all type metadata, then the
/// witness tables), and finally a pointer-represented `self` in the Swift
/// self register (`x20` / `swiftself`). The concrete value parameters are
/// indirect because `Self` and `A` are opaque:
///
///   x0  = &separatedBy
///   x1  = `Self` type metadata
///   x2  = `A` type metadata
///   x3  = `Self: StringProtocol` witness table
///   x4  = `A: StringProtocol` witness table
///   x20 = &self
///
/// The result is `[String]`, one pointer, returned directly in x0. Only the
/// two value pointers are needed: the metadata/witness arguments are ignored
/// because splitting reads the concrete `String` values directly. A value
/// whose layout is not a `String` (a cached generic `self`, a `Substring`)
/// is reported and answered with a valid empty array rather than misread.
pub fn s_swift_components_separated_by(env: &mut Environment, regs: &mut Regs) {
    let self_ptr = regs.x[20];
    let separator_ptr = regs.arg_int(0);
    let Some(self_bytes) = read_swift_string(env, self_ptr) else {
        i2d64_log::log_warn!(
            "[swift] StringProtocol.components(separatedBy:) with non-String self ({self_ptr:#x}); returning an empty [String]"
        );
        regs.set_ret_int(swift_string_array(&[]).unwrap_or(0));
        return;
    };
    let separator = match read_swift_string(env, separator_ptr) {
        Some(bytes) => bytes,
        None => {
            i2d64_log::log_warn!(
                "[swift] StringProtocol.components(separatedBy:) with unreadable separator ({separator_ptr:#x}); treating it as empty"
            );
            Vec::new()
        }
    };
    let parts = split_on_separator(&self_bytes, &separator);
    let mut words: Vec<[u64; 2]> = Vec::with_capacity(parts.len());
    for part in &parts {
        match swift_string_words(part) {
            Some(encoded) => words.push(encoded),
            None => {
                i2d64_log::log_warn!(
                    "[swift] StringProtocol.components(separatedBy:) could not allocate a component; returning an empty [String]"
                );
                words.clear();
                break;
            }
        }
    }
    regs.set_ret_int(swift_string_array(&words).unwrap_or(0));
}

/// `Swift.String.append(_ other: Swift.String)` (mutating method).
///
/// A mutating value-type method's `self` is indirect, so it arrives in x20
/// (`swiftself`) as a pointer to the 16-byte String value; the concrete
/// 16-byte `other` is passed directly in x0/x1. The call site in
/// `ellekit.print` is the string interpolation that builds
/// `":\(String(line))"`. Appending writes a fresh String value back into
/// `self` (a new allocation when it outgrows the small-string limit), which
/// is the copy-on-write result the caller would get from the stdlib.
pub fn s_swift_string_append(env: &mut Environment, regs: &mut Regs) {
    let self_ptr = regs.x[20];
    if self_ptr == 0 {
        i2d64_log::log_warn!(
            "[swift] String.append called with no self pointer; leaving the value unchanged"
        );
        regs.set_ret_int(0);
        return;
    }
    let Some(mut current) = read_swift_string(env, self_ptr) else {
        i2d64_log::log_warn!(
            "[swift] String.append: self at {self_ptr:#x} is not a readable String; leaving it unchanged"
        );
        regs.set_ret_int(0);
        return;
    };
    let other_high = regs.arg_int(1);
    let other_low = regs.arg_int(0);
    let Some(other) = swift_string_contents(env, other_low, other_high) else {
        i2d64_log::log_warn!(
            "[swift] String.append: argument ({other_low:#x}/{other_high:#x}) is not a readable String; leaving self unchanged"
        );
        regs.set_ret_int(0);
        return;
    };
    current.extend_from_slice(&other);
    match swift_string_words(&current) {
        Some(words) => unsafe {
            crate::guest_write_u64(self_ptr, words[0]);
            crate::guest_write_u64(self_ptr + 8, words[1]);
        },
        None => i2d64_log::log_warn!(
            "[swift] String.append: could not allocate the {} byte result; leaving self unchanged",
            current.len()
        ),
    }
    regs.set_ret_int(0);
}

/// `Swift.String.init<Subject>(describing: Subject)` — the unconstrained
/// generic initializer (`$sSS10describingSSx_tclufC`), selected when the
/// static type of the value is `Any` (the `ellekit.tprint` loop calls it
/// for `String(describing: item)`).
///
/// A struct allocating constructor's ABI is the method signature: the
/// `@in_guaranteed Subject` value arrives indirectly in x0, the implicit
/// generic argument (Subject metadata) in x1, the constructor's thin
/// `String.Type` self follows (the crash registers carry String metadata in
/// x2), and the 16-byte `String` result is returned directly in x0/x1.
///
/// The real implementation is `self.init(); _print_unlocked(instance,
/// &self)`; the protocol-conformance lookup and Mirror machinery that
/// `_print_unlocked` needs are not modelled. For an `Any` value the dynamic
/// type metadata is read from the 32-byte existential container (three-word
/// value buffer, metadata at +24) and the usual stdlib primitives are
/// formatted; anything else is reported once and yields a valid empty String.
pub fn s_swift_string_describing(env: &mut Environment, regs: &mut Regs) {
    let instance = regs.arg_int(0);
    let subject_metadata = regs.arg_int(1);
    let words = swift_described_words(env, subject_metadata, instance).unwrap_or_else(|| {
        i2d64_log::log_once!(
            "[swift] String(describing:) has no description for subject metadata {subject_metadata:#x}; returning an empty string"
        );
        swift_empty_string_words()
    });
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

/// Does this mangled symbol name the `Any` existential metadata
/// (`_$sypN`)?
fn swift_any_metadata_symbol(symbol: &str) -> bool {
    let mangled = symbol.strip_prefix('_').unwrap_or(symbol);
    let mangled = mangled.strip_prefix("$s").unwrap_or(mangled);
    mangled == "ypN" || mangled == "yp"
}

/// Recognize `Any`'s metadata, whether it is a missing data-symbol
/// trampoline (`_$sypN`) or an HLE-synthesized block keyed by its mangled
/// name.
fn swift_is_any_metadata(env: &Environment, metadata: GuestUSize) -> bool {
    if let Some(symbol) = swift_trampoline_symbol(env, metadata) {
        return swift_any_metadata_symbol(&symbol);
    }
    let Some(key) = swift_synthetic_symbol(metadata) else {
        return false;
    };
    match std::str::from_utf8(&key) {
        Ok(text) => swift_any_metadata_symbol(text),
        Err(_) => false,
    }
}

/// The description String for a value passed to `String(describing:)`.
fn swift_described_words(
    env: &mut Environment,
    subject_metadata: GuestUSize,
    instance: GuestUSize,
) -> Option<[u64; 2]> {
    if instance == 0 {
        return None;
    }
    if swift_is_any_metadata(env, subject_metadata) {
        // `Any` = { three-word inline value buffer; dynamic metadata }.
        let dynamic_metadata = swift_read_u64(instance + 24)?;
        if dynamic_metadata == 0 {
            return None;
        }
        return swift_synthetic_description(env, dynamic_metadata, instance);
    }
    swift_synthetic_description(env, subject_metadata, instance)
}

// ---------------------------------------------------------------------------
// Protocol witness dispatch thunks.
//
// `...Tj` symbols are the resilient dispatch thunks a client calls instead of
// indexing a witness table itself. Their ABI is the requirement's
// `@convention(witness_method: P)` type: the indirect `self` arrives in x20
// (`swiftself`), and the trailing witness signature puts the Self metadata in
// x0 and the Self witness table in x1. The thunk loads the requirement's
// witness function from the table and tail-calls it.
//
// A real guest conformance (table and implementation both in a loaded image)
// can be dispatched. Stdlib conformances are not present in an HLE session -
// their witness table is a missing-data-symbol trampoline and their
// implementation is in libswiftCore, which is routed to HLE - so for the
// stdlib primitives whose `description` is unambiguous, the HLE produces the
// text itself.
// ---------------------------------------------------------------------------

/// Requirement slot of `CustomStringConvertible.description` in a protocol
/// witness table. Slot 0 is the conformance descriptor, requirements start
/// at `WitnessTableFirstRequirementOffset` (1).
const SWIFT_WITNESS_DESCRIPTION: GuestUSize = 1;

/// Sentinel string for "no description available"; a valid empty Swift String.
fn swift_empty_string_words() -> [u64; 2] {
    swift_string_words(b"").unwrap_or([0, 0xe000_0000_0000_0000])
}

/// A stdlib primitive whose textual description this HLE can produce itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SwiftPrimitive {
    Int8,
    Int16,
    Int32,
    Int64,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    Bool,
    Float,
    Double,
    String,
}

/// Recognize a stdlib primitive from the mangled type itself (`Si`, `SS`,
/// `s5Int64V`, ...).
fn swift_primitive_from_mangling(mangling: &str) -> Option<SwiftPrimitive> {
    use SwiftPrimitive::*;
    Some(match mangling {
        "Si" => Int64,
        "Su" => UInt64,
        "Sb" => Bool,
        "SS" => String,
        "Sd" => Double,
        "Sf" => Float,
        "s4Int8V" => Int8,
        "s5Int16V" => Int16,
        "s5Int32V" => Int32,
        "s5Int64V" => Int64,
        "s5UInt8V" => UInt8,
        "s6UInt16V" => UInt16,
        "s6UInt32V" => UInt32,
        "s6UInt64V" => UInt64,
        _ => return None,
    })
}

/// Recognize a stdlib primitive's type metadata global, e.g. `_$sSiN` (Int),
/// `_$sSSN` (String), `_$ss5Int64VN` (Int64). The type mangling is followed
/// by a metadata operator (`N` address point, `Mf` full metadata, `ML` lazy
/// cache variable, ...); whichever one the client referenced, the name still
/// identifies the type.
fn swift_primitive_from_metadata_symbol(symbol: &str) -> Option<SwiftPrimitive> {
    let mangled = symbol.strip_prefix('_').unwrap_or(symbol);
    let mangled = mangled.strip_prefix("$s")?;
    let type_mangling = ["Mf", "MN", "ML", "Ma", "Mr", "Mi", "MI", "Mm", "N"]
        .iter()
        .find_map(|suffix| mangled.strip_suffix(suffix))
        .unwrap_or(mangled);
    swift_primitive_from_mangling(type_mangling)
}

/// Name behind an HLE trampoline address, with the `\0missing:` prefix
/// removed (the Mach-O leading underscore is left for the parser).
fn swift_trampoline_symbol(env: &Environment, addr: GuestUSize) -> Option<String> {
    let index = env.host_stub_index(addr)?;
    let name = env.dyld.name_of(index)?;
    let name = name.trim_start_matches('\0');
    let name = name.strip_prefix("missing:").unwrap_or(name);
    Some(name.to_string())
}

/// Name recorded for an HLE-synthesized metadata block
/// (`swift_getTypeByMangledName*` keys its block by the mangled name).
fn swift_synthetic_symbol(addr: GuestUSize) -> Option<Vec<u8>> {
    let table = symbol_table().lock().unwrap_or_else(|e| e.into_inner());
    table
        .iter()
        .find(|(_, &value)| value == addr)
        .map(|(name, _)| name.clone())
}

/// Which stdlib primitive the `Self` metadata describes, if it is one.
fn swift_primitive_for_metadata(env: &Environment, metadata: GuestUSize) -> Option<SwiftPrimitive> {
    if let Some(symbol) = swift_trampoline_symbol(env, metadata) {
        return swift_primitive_from_metadata_symbol(&symbol);
    }
    let key = swift_synthetic_symbol(metadata)?;
    let text = std::str::from_utf8(&key).ok()?;
    let text = text.strip_prefix("$s").unwrap_or(text);
    swift_primitive_from_mangling(text).or_else(|| {
        text.strip_suffix('N')
            .and_then(swift_primitive_from_mangling)
    })
}

/// Read `N` little-endian bytes at an untagged guest address.
fn swift_read_le<const N: usize>(addr: GuestUSize) -> Option<[u8; N]> {
    swift_read_bytes(addr, N)?.try_into().ok()
}

/// `Swift.Double`/`Swift.Float` description text: the shortest round-trip
/// decimal, with `.0` on integral finite values and Swift's spelling of the
/// non-finite values.
fn swift_float_text(is_nan: bool, is_negative: bool, is_infinite: bool, text: String) -> String {
    if is_nan {
        return "nan".to_string();
    }
    if is_infinite {
        return if is_negative {
            "-inf".to_string()
        } else {
            "inf".to_string()
        };
    }
    if text.chars().any(|c| c == '.' || c == 'e' || c == 'E') {
        text
    } else {
        format!("{text}.0")
    }
}

/// A `CustomStringConvertible.description` result for a stdlib primitive,
/// computed by the HLE instead of the (unavailable) libswiftCore witness.
fn swift_synthetic_description(
    env: &Environment,
    metadata: GuestUSize,
    self_ptr: GuestUSize,
) -> Option<[u64; 2]> {
    let primitive = swift_primitive_for_metadata(env, metadata)?;
    if self_ptr == 0 {
        return None;
    }
    match primitive {
        // A String's description is the string itself: hand back its words
        // rather than round-tripping through UTF-8.
        SwiftPrimitive::String => Some([swift_read_u64(self_ptr)?, swift_read_u64(self_ptr + 8)?]),
        SwiftPrimitive::Bool => {
            let value = swift_read_le::<1>(self_ptr)?[0];
            swift_string_words(if value != 0 { b"true" } else { b"false" })
        }
        SwiftPrimitive::Int8 => swift_string_words(
            i8::from_le_bytes(swift_read_le::<1>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::Int16 => swift_string_words(
            i16::from_le_bytes(swift_read_le::<2>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::Int32 => swift_string_words(
            i32::from_le_bytes(swift_read_le::<4>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::Int64 => swift_string_words(
            i64::from_le_bytes(swift_read_le::<8>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::UInt8 => swift_string_words(
            u8::from_le_bytes(swift_read_le::<1>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::UInt16 => swift_string_words(
            u16::from_le_bytes(swift_read_le::<2>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::UInt32 => swift_string_words(
            u32::from_le_bytes(swift_read_le::<4>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::UInt64 => swift_string_words(
            u64::from_le_bytes(swift_read_le::<8>(self_ptr)?)
                .to_string()
                .as_bytes(),
        ),
        SwiftPrimitive::Double => {
            let value = f64::from_le_bytes(swift_read_le::<8>(self_ptr)?);
            let text = swift_float_text(
                value.is_nan(),
                value.is_sign_negative(),
                value.is_infinite(),
                format!("{value}"),
            );
            swift_string_words(text.as_bytes())
        }
        SwiftPrimitive::Float => {
            let value = f32::from_le_bytes(swift_read_le::<4>(self_ptr)?);
            let text = swift_float_text(
                value.is_nan(),
                value.is_sign_negative(),
                value.is_infinite(),
                format!("{value}"),
            );
            swift_string_words(text.as_bytes())
        }
    }
}

/// The witness function for `description` if the table is real guest data
/// (its own conformance module emitted it). HLE dummy tables and missing
/// `...WP` data-symbol trampolines are not dispatchable and return None.
fn swift_description_witness(env: &Environment, witness_table: GuestUSize) -> Option<GuestUSize> {
    if witness_table < 0x1000 || env.host_stub_index(witness_table).is_some() {
        return None;
    }
    if env.memory.region_containing(witness_table).is_none() {
        return None;
    }
    // SAFETY: the table lives in mapped guest memory (checked above); the
    // slot is a pointer-sized word.
    let fn_ptr = unsafe { crate::guest_read_u64(witness_table + SWIFT_WITNESS_DESCRIPTION * 8) };
    if fn_ptr < 0x10000 || env.host_stub_index(fn_ptr).is_some() {
        return None;
    }
    let executable = env
        .memory
        .region_containing(fn_ptr)
        .is_some_and(|region| region.prot & i2d64_core::memory::PROT_EXEC != 0);
    executable.then_some(fn_ptr)
}

/// `Swift.CustomStringConvertible.description.getter` resilient method
/// dispatch thunk (`Tj`).
pub fn s_swift_custom_string_convertible_description(env: &mut Environment, regs: &mut Regs) {
    let metadata = regs.arg_int(0);
    let witness_table = regs.arg_int(1);
    let self_ptr = regs.x[20];

    // A guest-defined conformance has a real witness function; dispatch to
    // it with the same witness-method convention this thunk received.
    if let Some(witness) = swift_description_witness(env, witness_table) {
        let mut call = Regs::new();
        call.x[0] = metadata;
        call.x[1] = witness_table;
        call.x[20] = self_ptr;
        let stack_top = env.threads.current_stack_top();
        if i2d64_core::abi::call_guest_function(env, witness, &mut call, &[], stack_top).is_ok() {
            regs.x[0] = call.x[0];
            regs.x[1] = call.x[1];
            return;
        }
    }

    let words = swift_synthetic_description(env, metadata, self_ptr).unwrap_or_else(|| {
        i2d64_log::log_once!(
            "[swift] CustomStringConvertible.description: no implementation for metadata {metadata:#x} / witness table {witness_table:#x}; returning an empty string"
        );
        swift_empty_string_words()
    });
    // `String` is two words and is returned in x0/x1 (direct result).
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

// ---------------------------------------------------------------------------
// Type metadata accessors for Foundation's resilient structs.
//
// A struct compiled in another module with library evolution has a layout
// the client does not know. Clients call the `...Ma` metadata accessor, which
// takes a `MetadataRequest` in x0 and returns `MetadataResponse`
// `{ metadata, state }` in x0/x1 (state 0 = `MetadataState.Complete`).
// Foundation's Swift overlay is routed to HLE, so the accessors are answered
// here with metadata carrying the frozen Swift ABI layout:
//
//   word -1: value witness table pointer
//   word  0: metadata kind (1 = struct)
//   word  1: nominal type descriptor (identity is stable; no descriptor yet)
//   word  2: field offset vector (word 0 = offset of the first field)
//
// and a value witness table for a POD value: eight witness functions
// (initializeBufferWithCopyOfBuffer, destroy, initializeWithCopy,
// assignWithCopy, initializeWithTake, assignWithTake, getEnumTagSinglePayload,
// storeEnumTagSinglePayload), then at 0x40 size, stride, flags (alignment mask
// in the low 16 bits) and extraInhabitantCount. The witnesses point at HLE
// trampolines, so a guest that copies or destroys such a value calls back
// into the emulator.
// ---------------------------------------------------------------------------

/// Size of the eight required witness functions plus the four layout words.
const SWIFT_VWT_LEN: GuestUSize = 0x58;
/// Offset of `size` in a value witness table.
const SWIFT_VWT_SIZE_OFFSET: GuestUSize = 0x40;
/// Offset of `extraInhabitantCount` in a value witness table.
const SWIFT_VWT_EXTRA_INHABITANTS_OFFSET: GuestUSize = 0x54;
/// `MetadataKind` for a Swift struct.
const SWIFT_METADATA_KIND_STRUCT: u64 = 1;
/// `MetadataKind` for a Swift enum.
const SWIFT_METADATA_KIND_ENUM: u64 = 2;

// HLE entry points used as value-witness function pointers. They are
// registered so `host_stub_for_symbol` can hand out guest-callable
// trampolines for them.
const SWIFT_VWT_INIT_BUFFER: &str = "i2d64_swift_vwt_init_buffer";
const SWIFT_VWT_DESTROY: &str = "i2d64_swift_vwt_destroy";
const SWIFT_VWT_INIT_COPY: &str = "i2d64_swift_vwt_init_copy";
const SWIFT_VWT_ASSIGN_COPY: &str = "i2d64_swift_vwt_assign_copy";
const SWIFT_VWT_INIT_TAKE: &str = "i2d64_swift_vwt_init_take";
const SWIFT_VWT_ASSIGN_TAKE: &str = "i2d64_swift_vwt_assign_take";
const SWIFT_VWT_GET_ENUM_TAG: &str = "i2d64_swift_vwt_get_enum_tag";
const SWIFT_VWT_STORE_ENUM_TAG: &str = "i2d64_swift_vwt_store_enum_tag";

/// Stable metadata per synthesized type name.
fn struct_metadata_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, GuestUSize>> {
    static TABLE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, GuestUSize>>,
    > = std::sync::OnceLock::new();
    TABLE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// `size` of a value of `metadata`, taken from the value witness table at
/// `metadata[-1]`.
fn swift_metadata_size(metadata: GuestUSize) -> Option<GuestUSize> {
    if metadata < 8 {
        return None;
    }
    let vwt = swift_read_u64(metadata - 8)?;
    if vwt == 0 {
        return None;
    }
    swift_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET)
}

/// POD value-witness copy shared by the copy/assign witnesses. The value
/// witness protocol hands us two initialized/writable objects of the
/// metadata's size.
fn swift_vwt_copy_impl(dst: GuestUSize, src: GuestUSize, metadata: GuestUSize) {
    let Some(size) = swift_metadata_size(metadata) else {
        return;
    };
    if size == 0 || size > SWIFT_STRING_MAX_BYTES as u64 {
        return;
    }
    let dst = swift_untagged(dst);
    let src = swift_untagged(src);
    if dst < SWIFT_STRING_MIN_ADDRESS || src < SWIFT_STRING_MIN_ADDRESS {
        return;
    }
    // SAFETY: both addresses name objects of at least `size` bytes, as the
    // value witness protocol requires.
    unsafe { std::ptr::copy(src as *const u8, dst as *mut u8, size as usize) };
}

fn swift_vwt_copy_witness(regs: &mut Regs) {
    let dst = regs.arg_int(0);
    swift_vwt_copy_impl(dst, regs.arg_int(1), regs.arg_int(2));
    regs.set_ret_int(dst);
}

pub fn s_swift_vwt_init_buffer(_env: &mut Environment, regs: &mut Regs) {
    swift_vwt_copy_witness(regs);
}

/// `destroy` is a no-op: the synthesized types are POD.
pub fn s_swift_vwt_destroy(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_swift_vwt_init_copy(_env: &mut Environment, regs: &mut Regs) {
    swift_vwt_copy_witness(regs);
}

pub fn s_swift_vwt_assign_copy(_env: &mut Environment, regs: &mut Regs) {
    swift_vwt_copy_witness(regs);
}

pub fn s_swift_vwt_init_take(_env: &mut Environment, regs: &mut Regs) {
    swift_vwt_copy_witness(regs);
}

pub fn s_swift_vwt_assign_take(_env: &mut Environment, regs: &mut Regs) {
    swift_vwt_copy_witness(regs);
}

/// The synthesized types have no extra inhabitants, so the single-payload
/// enum witnesses never see a tagged value.
pub fn s_swift_vwt_get_enum_tag(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

pub fn s_swift_vwt_store_enum_tag(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(0);
}

/// Build (once per `key`) a complete Swift struct metadata record for a POD
/// value of `size` bytes with alignment `align`, including a value witness
/// table whose witnesses are HLE trampolines. Returns the metadata address
/// point.
fn synthetic_struct_metadata(
    env: &mut Environment,
    key: &str,
    size: GuestUSize,
    align: GuestUSize,
) -> Option<GuestUSize> {
    synthetic_value_metadata(env, key, size, align, SWIFT_METADATA_KIND_STRUCT)
}

/// Like [synthetic_struct_metadata] but with an explicit `MetadataKind`
/// (1 = struct, 2 = enum).
fn synthetic_value_metadata(
    env: &mut Environment,
    key: &str,
    size: GuestUSize,
    align: GuestUSize,
    kind: u64,
) -> Option<GuestUSize> {
    {
        let cache = struct_metadata_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&metadata) = cache.get(key) {
            return Some(metadata);
        }
    }
    let witnesses = [
        env.host_stub_for_symbol(SWIFT_VWT_INIT_BUFFER)?,
        env.host_stub_for_symbol(SWIFT_VWT_DESTROY)?,
        env.host_stub_for_symbol(SWIFT_VWT_INIT_COPY)?,
        env.host_stub_for_symbol(SWIFT_VWT_ASSIGN_COPY)?,
        env.host_stub_for_symbol(SWIFT_VWT_INIT_TAKE)?,
        env.host_stub_for_symbol(SWIFT_VWT_ASSIGN_TAKE)?,
        env.host_stub_for_symbol(SWIFT_VWT_GET_ENUM_TAG)?,
        env.host_stub_for_symbol(SWIFT_VWT_STORE_ENUM_TAG)?,
    ];
    let vwt = i2d64_core::memory::guest_malloc(SWIFT_VWT_LEN).to_bits();
    if vwt == 0 {
        return None;
    }
    let record = i2d64_core::memory::guest_malloc(32).to_bits();
    if record == 0 {
        return None;
    }
    let align = align.max(1);
    let stride = i2d64_core::mem::align_up(size.max(1), align);
    // Alignment mask in the low 16 bits; POD, inline and bitwise-takable stay
    // clear (those flag bits have inverted polarity).
    let flags = ((align - 1) & 0xffff) as u32;
    let vwt_base = swift_untagged(vwt);
    let record_base = swift_untagged(record);
    for (index, witness) in witnesses.iter().enumerate() {
        // SAFETY: fresh allocation of `SWIFT_VWT_LEN` bytes.
        unsafe { crate::guest_write_u64(vwt_base + index as GuestUSize * 8, *witness) };
    }
    // SAFETY: the remaining words sit inside the two fresh allocations.
    unsafe {
        crate::guest_write_u64(vwt_base + SWIFT_VWT_SIZE_OFFSET, size);
        crate::guest_write_u64(vwt_base + SWIFT_VWT_SIZE_OFFSET + 8, stride);
        crate::guest_write_u32(vwt_base + SWIFT_VWT_SIZE_OFFSET + 16, flags);
        crate::guest_write_u32(vwt_base + SWIFT_VWT_SIZE_OFFSET + 20, 0);
        crate::guest_write_u64(record_base, vwt);
        crate::guest_write_u64(record_base + 8, kind);
        crate::guest_write_u64(record_base + 16, 0);
        crate::guest_write_u64(record_base + 24, 0);
    }
    let metadata = record + 8;
    struct_metadata_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_string(), metadata);
    Some(metadata)
}

/// `(extension in Foundation): Swift.String.(Encoding).type metadata accessor`.
///
/// `String.Encoding` is a resilient struct with one `rawValue: UInt` field
/// declared in Foundation's Swift overlay, so its layout is 8 bytes, 8-byte
/// aligned, POD. The guest accesses `.utf8` through this accessor (it needs
/// the metadata to pass the Resilient value by reference) and may copy the
/// value through the metadata's value witnesses.
pub fn s_swift_string_encoding_metadata(env: &mut Environment, regs: &mut Regs) {
    // x0 is the MetadataRequest (0 = blocking complete). The synthesized
    // metadata is always complete, so the response state in x1 is 0.
    match synthetic_struct_metadata(env, "String.Encoding", 8, 8) {
        Some(metadata) => {
            regs.x[0] = metadata;
            regs.x[1] = 0;
        }
        None => {
            i2d64_log::log_once!(
                "[swift] String.Encoding metadata accessor: could not build metadata (no host trampolines?); returning incomplete metadata"
            );
            regs.x[0] = 0;
            // MetadataState::Abstract (0xff): nothing may assume a layout.
            regs.x[1] = 0xff;
        }
    }
}

// ---------------------------------------------------------------------------
// Swift overlay value types and their type-metadata accessors
//
// libswiftCore / libswiftFoundation / libswiftDispatch are HLE-backed, so
// every type they export reaches the guest through a missing symbol. The
// metadata accessors (`$s...VMa` / `$s...OMa`) can be synthesized generically
// from a layout table; the few value types on BiliBili's start-up path also
// have their trivial accessors (UUID.init/uuidString, DispatchQoS statics,
// DispatchQueue's Swift initializer) implemented here.
// ---------------------------------------------------------------------------

/// `(size, alignment)` for imported Swift value types whose metadata the app
/// reaches through a `...VMa` / `...OMa` accessor. Keyed by the type mangling
/// without the `$s` prefix. Unknown types fall back to a conservative
/// 16-byte, 8-aligned POD box (enough for every Foundation/Dispatch value
/// type the app touches here; the app's generic code uses the metadata's
/// stride consistently).
fn swift_value_layout(mangling: &str) -> (GuestUSize, GuestUSize) {
    const TABLE: &[(&str, GuestUSize, GuestUSize)] = &[
        // Foundation value types.
        ("10Foundation4UUIDV", 16, 8),
        ("10Foundation4DateV", 8, 8),
        ("10Foundation4DataV", 16, 8),
        // Dispatch overlay.
        ("8Dispatch0A3QoSV", 16, 8),
        ("8Dispatch0A3QoSV0B6SClassO", 1, 1),
        ("8Dispatch0A4TimeV", 8, 8),
        ("8Dispatch0A12TimeIntervalO", 9, 8),
        ("8Dispatch0A13WorkItemFlagsV", 8, 8),
        ("So17OS_dispatch_queueC8DispatchE10AttributesV", 8, 8),
        ("So17OS_dispatch_queueC8DispatchE16SchedulerOptionsV", 8, 8),
        (
            "So17OS_dispatch_queueC8DispatchE20AutoreleaseFrequencyO",
            1,
            1,
        ),
        // Sugared stdlib generic types (their accessors are `$sSaMa` etc.).
        ("Sa", 8, 8), // Array: one storage pointer
        ("SD", 8, 8), // Dictionary: one storage pointer
        ("Sh", 8, 8), // Set: one storage pointer
    ];
    match TABLE.iter().find(|(name, _, _)| *name == mangling) {
        Some((_, size, align)) => (*size, *align),
        None => (16, 8),
    }
}

/// Family resolver for Swift type-metadata accessors (`$s...VMa`,
/// `$s...OMa`). Class metadata accessors (`...CMa`) stay unresolved: Swift
/// class metadata is an Objective-C class object, which a synthetic value
/// record cannot replace.
pub fn family_resolve(name: &str) -> Option<HostFn> {
    let clean = name.trim_start_matches('\0');
    let clean = clean.strip_prefix("missing:").unwrap_or(clean);
    let clean = clean.trim_start_matches('_');
    if !clean.starts_with("$s") {
        return None;
    }
    if clean == "$sSqMa" {
        return Some(s_swift_optional_metadata);
    }
    if clean.ends_with("VMa") || clean.ends_with("OMa") {
        return Some(s_swift_generic_type_metadata);
    }
    if matches!(clean, "$sSaMa" | "$sSDMa" | "$sShMa") {
        return Some(s_swift_generic_type_metadata);
    }
    None
}

/// Generic handler for synthesized `VMa` / `OMa` accessors; the concrete type
/// comes from the symbol currently being dispatched.
pub fn s_swift_generic_type_metadata(env: &mut Environment, regs: &mut Regs) {
    let symbol = env
        .current_dispatch_symbol()
        .map(|s| s.trim_start_matches('\0').to_string())
        .unwrap_or_default();
    let clean = symbol.trim_start_matches('\0');
    let clean = clean.strip_prefix("missing:").unwrap_or(clean);
    let clean = clean.trim_start_matches('_');
    let Some(mangled) = clean.strip_prefix("$s") else {
        regs.x[0] = 0;
        regs.x[1] = 0xff;
        return;
    };
    let type_mangling = mangled.strip_suffix("Ma").unwrap_or(mangled);
    let (size, align) = swift_value_layout(type_mangling);
    let kind = if mangled.ends_with("OMa") {
        SWIFT_METADATA_KIND_ENUM
    } else {
        SWIFT_METADATA_KIND_STRUCT
    };
    match synthetic_value_metadata(env, clean, size, align, kind) {
        Some(metadata) => {
            regs.x[0] = metadata;
            regs.x[1] = 0; // MetadataState::complete
        }
        None => {
            i2d64_log::log_once!(
                "[swift] metadata accessor {clean}: could not build metadata (no host trampolines?); returning incomplete metadata"
            );
            regs.x[0] = 0;
            regs.x[1] = 0xff;
        }
    }
}

/// Layout of `Optional<Wrapped>`: if the wrapped type has extra inhabitants
/// (a class/ObjC reference, or a value with spare bit patterns such as
/// String/Array/Dictionary/Set), the `.none` tag uses one of them and the
/// optional keeps the wrapped layout; otherwise a tag byte is appended.
fn optional_layout(wrapped: GuestUSize) -> (GuestUSize, GuestUSize) {
    if wrapped < 0x10000 {
        // Unknown wrapped metadata (nil or an HLE stub): assume one word.
        return (8, 8);
    }
    if let Some(vwt) = swift_read_u64(wrapped - 8) {
        if vwt >= 0x10000 {
            if let Some(size) = swift_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET) {
                // SAFETY: the value witness table is in guest memory.
                let flags = unsafe { crate::guest_read_u32(vwt + SWIFT_VWT_FLAGS_OFFSET) };
                // SAFETY: as above.
                let extra =
                    unsafe { crate::guest_read_u32(vwt + SWIFT_VWT_EXTRA_INHABITANTS_OFFSET) };
                let align = ((flags as GuestUSize) & 0xffff) + 1;
                if size > 0 && size <= 4096 && align.is_power_of_two() && align <= 4096 {
                    if extra > 0 {
                        return (size, align);
                    }
                    return (size + 1, align);
                }
            }
        }
    }
    (16, 8)
}

/// `Swift.Optional<Wrapped>` metadata accessor (`$sSqMa`): x0 =
/// MetadataRequest, x1 = Wrapped metadata; the metadata returns in x0 and the
/// request response in x1.
pub fn s_swift_optional_metadata(env: &mut Environment, regs: &mut Regs) {
    let wrapped = regs.x[1];
    let (size, align) = optional_layout(wrapped);
    let key = format!("Sq:{wrapped:#x}");
    match synthetic_value_metadata(env, &key, size, align, SWIFT_METADATA_KIND_ENUM) {
        Some(metadata) => {
            regs.x[0] = metadata;
            regs.x[1] = 0; // MetadataState::complete
        }
        None => {
            regs.x[0] = 0;
            regs.x[1] = 0xff;
        }
    }
}

// ---- Foundation.UUID ------------------------------------------------------

const SWIFT_UUID_BYTES: GuestUSize = 16;

/// `(extension in Foundation): Foundation.UUID.init()` — resilient value-type
/// initializer: the 16-byte result buffer arrives in x8.
pub fn s_swift_uuid_init(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[8];
    if out == 0 {
        regs.set_ret_int(0);
        return;
    }
    let mut bytes = [0u8; SWIFT_UUID_BYTES as usize];
    crate::libc::host_entropy(&mut bytes);
    // SAFETY: x8 is the caller's 16-byte UUID result buffer.
    unsafe { crate::guest_write(out, &bytes) };
    regs.x[0] = out;
    regs.x[8] = out;
}

/// `(extension in Foundation): Foundation.UUID.uuidString.getter` — self
/// pointer in x20, Swift String returned in x0/x1.
pub fn s_swift_uuid_uuid_string(env: &mut Environment, regs: &mut Regs) {
    let self_ptr = regs.x[20];
    let mut bytes = [0u8; SWIFT_UUID_BYTES as usize];
    if self_ptr != 0 && env.memory.is_mapped(self_ptr, SWIFT_UUID_BYTES) {
        // SAFETY: the mapped range covers the 16-byte UUID value.
        bytes.copy_from_slice(&unsafe { crate::guest_read(self_ptr, SWIFT_UUID_BYTES as usize) });
    }
    let text = format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    );
    let words = swift_string_words(text.as_bytes()).unwrap_or_else(swift_empty_string_words);
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

/// `(extension in Foundation): Foundation.UUID.==` — both resilient values
/// arrive as pointers.
pub fn s_swift_uuid_equal(env: &mut Environment, regs: &mut Regs) {
    let lhs = regs.arg_int(0);
    let rhs = regs.arg_int(1);
    let equal = lhs != 0
        && rhs != 0
        && env.memory.is_mapped(lhs, SWIFT_UUID_BYTES)
        && env.memory.is_mapped(rhs, SWIFT_UUID_BYTES)
        && unsafe { crate::guest_read(lhs, SWIFT_UUID_BYTES as usize) }
            == unsafe { crate::guest_read(rhs, SWIFT_UUID_BYTES as usize) };
    regs.set_ret_bool(equal);
}

// ---- Swift.Dispatch overlay ----------------------------------------------

fn swift_ret_string(regs: &mut Regs, text: &str) {
    let words = swift_string_words(text.as_bytes()).unwrap_or_else(swift_empty_string_words);
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

/// `DispatchQoS` is `{ qosClass: QoSClass (u8), relativePriority: Int }`
/// (16 bytes, 8-aligned); the tag values follow the QOSClass declaration
/// order: background=0, utility=1, default=2, userInitiated=3,
/// userInteractive=4, unspecified=5.
fn dispatch_qos_static(regs: &mut Regs, tag: u8) {
    let out = regs.x[8];
    if out != 0 {
        let mut value = [0u8; 16];
        value[0] = tag;
        // SAFETY: x8 is the caller's 16-byte DispatchQoS result buffer.
        unsafe { crate::guest_write(out, &value) };
    }
    regs.x[0] = out;
    regs.x[8] = out;
}

pub fn s_swift_dispatch_qos_background(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 0);
}

pub fn s_swift_dispatch_qos_utility(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 1);
}

pub fn s_swift_dispatch_qos_default(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 2);
}

pub fn s_swift_dispatch_qos_user_initiated(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 3);
}

pub fn s_swift_dispatch_qos_user_interactive(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 4);
}

pub fn s_swift_dispatch_qos_unspecified(_env: &mut Environment, regs: &mut Regs) {
    dispatch_qos_static(regs, 5);
}

fn dispatch_enum_case(regs: &mut Regs, tag: u64) {
    regs.set_ret_int(tag);
}

pub fn s_swift_dispatch_qosclass_background(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 0);
}

pub fn s_swift_dispatch_qosclass_utility(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 1);
}

pub fn s_swift_dispatch_qosclass_default(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 2);
}

pub fn s_swift_dispatch_qosclass_user_initiated(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 3);
}

pub fn s_swift_dispatch_qosclass_user_interactive(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 4);
}

pub fn s_swift_dispatch_qosclass_unspecified(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 5);
}

/// `DispatchQoS.qosClass` getter: self is indirect (x20) for the resilient
/// DispatchQoS struct.
pub fn s_swift_dispatch_qos_class(env: &mut Environment, regs: &mut Regs) {
    let self_ptr = regs.x[20];
    let tag = if self_ptr != 0 && env.memory.is_mapped(self_ptr, 1) {
        // SAFETY: the mapped range covers the qosClass tag byte.
        unsafe { crate::guest_read(self_ptr, 1)[0] }
    } else {
        5
    };
    regs.set_ret_int(tag as u64);
}

/// `DispatchQueue.Attributes.concurrent`: an OptionSet whose rawValue is
/// `1 << 1` on Darwin; returned indirectly through x8.
pub fn s_swift_dispatch_attributes_concurrent(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[8];
    if out != 0 {
        // SAFETY: x8 is the caller's 8-byte Attributes result buffer.
        unsafe { crate::guest_write_u64(out, 1 << 1) };
    }
    regs.x[0] = out;
    regs.x[8] = out;
}

pub fn s_swift_dispatch_autorelease_inherit(_env: &mut Environment, regs: &mut Regs) {
    dispatch_enum_case(regs, 0);
}

/// `DispatchTime.now()` — monotonic nanoseconds, returned indirectly in x8.
pub fn s_swift_dispatch_time_now(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[8];
    let now = crate::dispatch_pthread::monotonic_ns();
    if out != 0 {
        // SAFETY: x8 is the caller's 8-byte DispatchTime result buffer.
        unsafe { crate::guest_write_u64(out, now) };
    }
    regs.x[0] = out;
    regs.x[8] = out;
}

/// `DispatchTime.distantFuture` — `DISPATCH_TIME_FOREVER`.
pub fn s_swift_dispatch_time_distant_future(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[8];
    if out != 0 {
        // SAFETY: x8 is the caller's 8-byte DispatchTime result buffer.
        unsafe { crate::guest_write_u64(out, u64::MAX) };
    }
    regs.x[0] = out;
    regs.x[8] = out;
}

/// `DispatchTime.uptimeNanoseconds` getter: self pointer in x20.
pub fn s_swift_dispatch_time_uptime_nanos(env: &mut Environment, regs: &mut Regs) {
    let self_ptr = regs.x[20];
    let value = if self_ptr != 0 && env.memory.is_mapped(self_ptr, 8) {
        // SAFETY: the mapped range covers the rawValue word.
        unsafe { crate::guest_read_u64(self_ptr) }
    } else {
        0
    };
    regs.set_ret_int(value);
}

/// `DispatchQueue.main` class property.
pub fn s_swift_dispatch_queue_main(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(crate::state(env).dispatch.main_queue_ptr);
}

/// `DispatchQueue.global(qos:)` class function.
pub fn s_swift_dispatch_queue_global(env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(crate::state(env).dispatch.global_queue_ptr);
}

/// `DispatchQueue.label` getter (self in x20 for the Swift method).
pub fn s_swift_dispatch_queue_label(env: &mut Environment, regs: &mut Regs) {
    let self_obj = if regs.x[20] != 0 {
        regs.x[20]
    } else {
        regs.x[0]
    };
    let label_ptr = crate::state(env)
        .dispatch
        .queue_labels
        .get(&self_obj)
        .copied()
        .unwrap_or(0);
    let text = if label_ptr != 0 {
        crate::guest_cstring(env, label_ptr)
    } else {
        None
    }
    .unwrap_or_else(|| "i2d64.queue".to_string());
    swift_ret_string(regs, &text);
}

/// `extension Dispatch: DispatchQueue.init(label:qos:attributes:autoreleaseFrequency:target:)`.
/// Label String arrives in x0/x1; the resilient parameter values are passed
/// indirectly in x2 (DispatchQoS*), x3 (Attributes*) and x4
/// (AutoreleaseFrequency*); the target queue (or nil) is x5. The HLE queue
/// ignores QoS/attributes (all work drains on the main queue) but keeps the
/// label for `dispatch_queue_get_label`.
pub fn s_swift_dispatch_queue_init(env: &mut Environment, regs: &mut Regs) {
    let label = swift_string_contents(env, regs.x[0], regs.x[1]).unwrap_or_default();
    let q = crate::state(env).objc.alloc_object("OS_dispatch_queue");
    if q != 0 {
        let text = String::from_utf8_lossy(&label).into_owned();
        let cstr = crate::guest_strdup(&text);
        crate::state(env).dispatch.queue_labels.insert(q, cstr);
        let target = regs.x[5];
        if target != 0 && target != q {
            crate::state(env).dispatch.queue_targets.insert(q, target);
        }
    }
    regs.set_ret_int(q);
}

/// `Swift.String.hashValue` getter: the 16-byte String value arrives in
/// x0/x1. Any stable hash satisfies the app's use (`"%lx"` label suffix).
pub fn s_swift_string_hash_value(env: &mut Environment, regs: &mut Regs) {
    let bytes = swift_string_contents(env, regs.x[0], regs.x[1]).unwrap_or_default();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    regs.set_ret_int(hash);
}

/// `Swift.String.hash(into:)`. With self passed last (Swift's method ABI):
/// x0 = &Hasher, x1/x2 = the String value. The UTF-8 bytes are appended to the
/// hasher's `_TailBuffer`/SipHash state, matching `Hasher.combine(bytes:)`.
pub fn s_swift_string_hash_into(env: &mut Environment, regs: &mut Regs) {
    let text = swift_string_contents(env, regs.x[1], regs.x[2]).unwrap_or_default();
    if !hasher_append_guest_bytes(env, regs.x[0], &text) {
        i2d64_log::log_warn!(
            "[swift] String.hash(into:) called without a writable hasher ({:#x})",
            regs.x[0]
        );
    }
}

/// `Hasher.combine(bytes:)`: x0 = &Hasher, x1 = base address, x2 = byte count.
pub fn s_hasher_combine_bytes(env: &mut Environment, regs: &mut Regs) {
    let base = regs.x[1];
    let count = regs.x[2];
    if count == 0 {
        return;
    }
    if count > (1 << 24) || base < 0x10000 || !env.memory.is_mapped(base, count) {
        i2d64_log::log_warn!(
            "[swift] Hasher.combine(bytes:) with an unusable buffer ({base:#x}, {count} bytes)"
        );
        return;
    }
    let bytes = unsafe { crate::guest_read(base, count as usize) };
    if !hasher_append_guest_bytes(env, regs.x[0], &bytes) {
        i2d64_log::log_warn!(
            "[swift] Hasher.combine(bytes:) called without a writable hasher ({:#x})",
            regs.x[0]
        );
    }
}

/// `Swift._stringCompareWithSmolCheck(_ lhs: String, _ rhs: String,
/// expecting: _StringComparisonResult) -> Bool`: x0/x1 = lhs words, x2/x3 =
/// rhs words, x4 = expected result (0 = equal, 1 = less, 2 = greater).
pub fn s_swift_string_compare_with_smol_check(env: &mut Environment, regs: &mut Regs) {
    let lhs = swift_string_contents(env, regs.x[0], regs.x[1]);
    let rhs = swift_string_contents(env, regs.x[2], regs.x[3]);
    let expected = (regs.x[4] & 0xff) as u8;
    let result = match (lhs, rhs) {
        (Some(a), Some(b)) => {
            let cmp = if a == b {
                0
            } else if a < b {
                1
            } else {
                2
            };
            cmp == expected
        }
        _ => false,
    };
    regs.set_ret_bool(result);
}

/// `(extension in Foundation): Dictionary._unconditionallyBridgeFromObjectiveC(_ source: NSDictionary?) -> Dictionary<Key, Value>`.
///
/// ABI: x0 = NSDictionary? (source), x1 = Key type metadata, x2 = Value type
/// metadata, x3 = Key's Hashable conformance witness; the result is the
/// Dictionary's single storage word in x0.
///
/// The bridge builds the native Swift 5.9 dictionary storage that the app's
/// inlined lookups read (count @ +0x10, scale @ +0x20, hash seed @ +0x28,
/// keys @ +0x30, values @ +0x38, inline bucket bitmap at +0x40). Only
/// `[String: String]` is bridged (the `ProcessInfo.environment` case used by
/// BiliBili); other type pairs get an empty dictionary and a one-time warning.
pub fn s_swift_dictionary_bridge_from_nsdictionary(env: &mut Environment, regs: &mut Regs) {
    let source = regs.x[0];
    let string_valued = matches!(
        swift_primitive_for_metadata(env, regs.x[1]),
        Some(SwiftPrimitive::String)
    ) && matches!(
        swift_primitive_for_metadata(env, regs.x[2]),
        Some(SwiftPrimitive::String)
    );
    if !string_valued {
        i2d64_log::log_once!(
            "[swift] Dictionary._unconditionallyBridgeFromObjectiveC: only String/String is bridged; returning an empty dictionary"
        );
        regs.set_ret_int(build_swift_string_dictionary(env, &[]));
        return;
    }
    let pairs: Vec<(String, GuestUSize)> = if source != 0 {
        crate::state(env)
            .objc
            .objects
            .get(&source)
            .map(|o| o.dict_val.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(pairs.len());
    for (key_text, value_obj) in pairs {
        let value_text = crate::state(env)
            .objc
            .read_nsstring(value_obj)
            .unwrap_or_default();
        entries.push((key_text.into_bytes(), value_text.into_bytes()));
    }
    regs.set_ret_int(build_swift_string_dictionary(env, &entries));
}

/// Build a native Swift 5.9 `Dictionary<String, String>` storage from key/
/// value UTF-8 texts. Buckets are placed with the same SipHash the guest
/// computes (hash seed 0, stored at +0x28), so inlined `_NativeDictionary`
/// lookups find the keys.
fn build_swift_string_dictionary(
    env: &mut Environment,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> GuestUSize {
    let count = entries.len();
    let mut scale: u8 = 1;
    while (1usize << scale) < count.saturating_mul(2).max(2) {
        scale += 1;
    }
    let bucket_count = 1usize << scale;
    let mask = bucket_count - 1;
    let bitmap_words = bucket_count.div_ceil(64).max(1);
    let storage = i2d64_core::memory::guest_malloc((0x40 + bitmap_words * 8) as u64).to_bits();
    let keys = i2d64_core::memory::guest_malloc((bucket_count * 16) as u64).to_bits();
    let values = i2d64_core::memory::guest_malloc((bucket_count * 16) as u64).to_bits();
    if storage == 0 || keys == 0 || values == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(storage, 0x40 + bitmap_words * 8);
        crate::guest_zero(keys, bucket_count * 16);
        crate::guest_zero(values, bucket_count * 16);
        // Swift object header (HLE refcount convention: strong/unowned at +8).
        crate::guest_write_u64(storage, dummy_for(b"__DictionaryStorage"));
        crate::guest_write_u64(storage + 8, 0x0000_0001_0000_0001);
        crate::guest_write_u64(storage + 0x10, count as u64);
        crate::guest_write_u64(storage + 0x18, (bucket_count * 3 / 4) as u64);
        crate::guest_write(storage + 0x20, &[scale]);
        crate::guest_write_u64(storage + 0x28, 0); // hash seed
        crate::guest_write_u64(storage + 0x30, keys);
        crate::guest_write_u64(storage + 0x38, values);
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(storage, (1, 1));
    for (key, value) in entries {
        let Some(key_words) = swift_string_words(key) else {
            continue;
        };
        let Some(value_words) = swift_string_words(value) else {
            continue;
        };
        let hash = swift_string_hash_with_seed(env, key, 0);
        let mut bucket = (hash as usize) & mask;
        let start = bucket;
        loop {
            let word =
                unsafe { crate::guest_read_u64(storage + 0x40 + (bucket / 64) as GuestUSize * 8) };
            if (word >> (bucket % 64)) & 1 == 0 {
                break;
            }
            bucket = (bucket + 1) & mask;
            if bucket == start {
                break;
            }
        }
        unsafe {
            let key_slot = keys + (bucket * 16) as GuestUSize;
            let value_slot = values + (bucket * 16) as GuestUSize;
            crate::guest_write_u64(key_slot, key_words[0]);
            crate::guest_write_u64(key_slot + 8, key_words[1]);
            crate::guest_write_u64(value_slot, value_words[0]);
            crate::guest_write_u64(value_slot + 8, value_words[1]);
            let word_ptr = storage + 0x40 + (bucket / 64) as GuestUSize * 8;
            let old = crate::guest_read_u64(word_ptr);
            crate::guest_write_u64(word_ptr, old | (1u64 << (bucket % 64)));
        }
    }
    storage
}

/// Allocate an empty Swift 5.9 `_DictionaryStorage`: count +0x10, capacity
/// (max entries, 3/4 of the bucket count) +0x18, scale (u8) +0x20, hash seed
/// +0x28, keys pointer +0x30, values pointer +0x38, inline bucket bitmap at
/// +0x40. `metatype` becomes the object's isa. The element strides are not
/// stored anywhere — guest code uses compile-time strides — so the backing
/// arrays are generously sized (64 bytes per bucket, 32 for capacities over
/// 4096) and zeroed.
fn new_swift_dictionary_storage(capacity: usize, metatype: GuestUSize, seed: u64) -> GuestUSize {
    let capacity = capacity.min(1 << 20);
    let mut scale: u8 = 2;
    let target = capacity.saturating_mul(2).max(4);
    while scale < 24 && (1usize << scale) < target {
        scale += 1;
    }
    let bucket_count = 1usize << scale;
    let bitmap_words = bucket_count.div_ceil(64).max(1);
    let stride = if capacity > 4096 { 32usize } else { 64usize };
    let storage = i2d64_core::memory::guest_malloc((0x40 + bitmap_words * 8) as u64).to_bits();
    let keys = i2d64_core::memory::guest_malloc((bucket_count * stride) as u64).to_bits();
    let values = i2d64_core::memory::guest_malloc((bucket_count * stride) as u64).to_bits();
    if storage == 0 || keys == 0 || values == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(storage, 0x40 + bitmap_words * 8);
        crate::guest_zero(keys, bucket_count * stride);
        crate::guest_zero(values, bucket_count * stride);
        crate::guest_write_u64(storage, metatype);
        crate::guest_write_u64(storage + 8, 0x0000_0001_0000_0001);
        crate::guest_write_u64(storage + 0x10, 0);
        crate::guest_write_u64(storage + 0x18, (bucket_count * 3 / 4) as u64);
        crate::guest_write(storage + 0x20, &[scale]);
        crate::guest_write_u64(storage + 0x28, seed);
        crate::guest_write_u64(storage + 0x30, keys);
        crate::guest_write_u64(storage + 0x38, values);
    }
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(storage, (1, 1));
    storage
}

/// `Swift._DictionaryStorage.allocate(capacity:)` — a class static method, so
/// `Self` (the class metatype) arrives in x20 (swiftself) and the capacity in
/// x0; the new storage object is returned in x0.
pub fn s_swift_dictionary_storage_allocate(_env: &mut Environment, regs: &mut Regs) {
    let capacity = (regs.x[0] as usize).min(1 << 20);
    let metatype = if regs.x[20] >= 0x10000 {
        regs.x[20]
    } else if regs.x[1] >= 0x10000 {
        regs.x[1]
    } else {
        0
    };
    regs.set_ret_int(new_swift_dictionary_storage(capacity, metatype, 0));
}

/// `Swift._DictionaryStorage.resize(original:capacity:move:)`: x0 = original
/// storage, x1 = capacity (entries), x2 = move, x20 = Self metatype.
///
/// The guest's specialized resize caller re-inserts the original entries into
/// the returned storage itself (hashing with the new storage's seed and
/// reading the old storage's bitmap/keys/values); it then clears the old
/// table when `move` is set. So the returned storage must start empty, with
/// the original's hash seed and a proper capacity field.
pub fn s_swift_dictionary_storage_resize(env: &mut Environment, regs: &mut Regs) {
    let original = regs.x[0];
    let capacity = (regs.x[1] as usize).min(1 << 20);
    let metatype = if regs.x[20] >= 0x10000 {
        regs.x[20]
    } else if regs.x[3] >= 0x10000 {
        regs.x[3]
    } else {
        0
    };
    let seed = if original != 0 && env.memory.is_mapped(original + 0x28, 8) {
        unsafe { crate::guest_read_u64(original + 0x28) }
    } else {
        0
    };
    regs.set_ret_int(new_swift_dictionary_storage(capacity, metatype, seed));
}

/// `Swift._DictionaryStorage.copy(original:)`: x0 = original storage, x20 =
/// Self metatype. The guest's specialized copy caller re-inserts the original
/// entries into the returned storage itself, so it starts empty with the
/// original's seed and enough capacity for the original's entries.
pub fn s_swift_dictionary_storage_copy(env: &mut Environment, regs: &mut Regs) {
    let original = regs.x[0];
    let metatype = if regs.x[20] >= 0x10000 { regs.x[20] } else { 0 };
    let (capacity, seed) = if original >= 0x10000 && env.memory.is_mapped(original + 0x10, 0x10) {
        // SAFETY: the original storage header is mapped guest memory.
        let count = unsafe { crate::guest_read_u64(original + 0x10) } as usize;
        // SAFETY: as above.
        let capacity = unsafe { crate::guest_read_u64(original + 0x18) } as usize;
        // SAFETY: as above.
        let seed = unsafe { crate::guest_read_u64(original + 0x28) };
        (capacity.max(count + 1), seed)
    } else {
        (4, 0)
    };
    regs.set_ret_int(new_swift_dictionary_storage(capacity, metatype, seed));
}

/// Resolve the Swift stdlib's empty-collection singletons. They are imported
/// as data symbols and the guest treats the bound address as the object
/// itself (count at +0x10); returning a missing-symbol code stub made an
/// empty dictionary literal read instruction bytes as a count and iterate
/// garbage.
pub fn resolve_empty_singleton(env: &mut Environment, symbol: &str) -> Option<GuestUSize> {
    let name = symbol.trim_start_matches('_');
    let index = match name {
        "swiftEmptyArrayStorage" => 0,
        "swiftEmptyDictionarySingleton" => 1,
        "swiftEmptySetSingleton" => 2,
        _ => return None,
    };
    let cached = crate::state(env).swift.empty_singletons[index];
    if cached != 0 {
        return Some(cached);
    }
    let obj = match index {
        0 => build_empty_array_storage(),
        1 => build_swift_string_dictionary(env, &[]),
        _ => build_empty_set_singleton(),
    };
    if obj == 0 {
        return None;
    }
    crate::state(env).swift.empty_singletons[index] = obj;
    // The stdlib singletons are immortal; keep their refcounts far from zero
    // so HLE retain/release arithmetic never drops them.
    arc_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(obj, (1 << 30, 1 << 30));
    Some(obj)
}

/// `__swiftEmptyArrayStorage`: `_ContiguousArrayStorage` header only — count 0
/// at +0x10, capacity 0 at +0x18 (elements start at +0x20).
fn build_empty_array_storage() -> GuestUSize {
    let obj = i2d64_core::memory::guest_malloc(0x20).to_bits();
    if obj == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(obj, 0x20);
        crate::guest_write_u64(obj, dummy_for(b"__EmptyArrayStorage"));
        crate::guest_write_u64(obj + 8, 0x0000_0001_0000_0001);
        crate::guest_write_u64(obj + 0x10, 0);
        crate::guest_write_u64(obj + 0x18, 0);
    }
    obj
}

/// `__swiftEmptySetSingleton`: the Swift 5.9 set storage header (count, scale,
/// seed, elements pointer, inline bitmap) with every bucket bit clear. The
/// dictionary-layout slots are kept zeroed as well so a lookup on the empty
/// set never finds a key.
fn build_empty_set_singleton() -> GuestUSize {
    let bucket_count = 2usize;
    let stride = 64usize;
    let storage = i2d64_core::memory::guest_malloc(0x48).to_bits();
    let elements = i2d64_core::memory::guest_malloc((bucket_count * stride) as u64).to_bits();
    let spare = i2d64_core::memory::guest_malloc((bucket_count * stride) as u64).to_bits();
    if storage == 0 || elements == 0 || spare == 0 {
        return 0;
    }
    unsafe {
        crate::guest_zero(storage, 0x48);
        crate::guest_zero(elements, bucket_count * stride);
        crate::guest_zero(spare, bucket_count * stride);
        crate::guest_write_u64(storage, dummy_for(b"__EmptySetStorage"));
        crate::guest_write_u64(storage + 8, 0x0000_0001_0000_0001);
        crate::guest_write_u64(storage + 0x10, 0);
        crate::guest_write(storage + 0x20, &[1u8]); // scale: 2 buckets
        crate::guest_write_u64(storage + 0x28, 0);
        crate::guest_write_u64(storage + 0x30, elements);
        crate::guest_write_u64(storage + 0x38, spare);
    }
    storage
}

/// `Swift.CommandLine.argc` — the emulated process has one argument
/// ("bili-universal").
pub fn s_swift_commandline_argc(_env: &mut Environment, regs: &mut Regs) {
    regs.set_ret_int(1);
}

/// `Swift.CommandLine.unsafeArgv` — pointer to a NULL-terminated argv array
/// holding the executable name. Allocated per call; the runtime never frees
/// `argv`.
pub fn s_swift_commandline_argv(_env: &mut Environment, regs: &mut Regs) {
    let prog = crate::guest_strdup("bili-universal");
    let argv = i2d64_core::memory::guest_malloc(16).to_bits();
    if argv != 0 {
        // SAFETY: the 16-byte block holds the argv words.
        unsafe {
            crate::guest_write_u64(argv, prog);
            crate::guest_write_u64(argv + 8, 0);
        }
    }
    regs.set_ret_int(argv);
}

/// `(extension in Foundation): String._bridgeToObjectiveC()` — allocate an HLE
/// NSString carrying the String's UTF-8 contents.
pub fn s_swift_string_bridge_to_objectivec(env: &mut Environment, regs: &mut Regs) {
    let text = swift_string_contents(env, regs.x[0], regs.x[1]).unwrap_or_default();
    let ns = crate::state(env)
        .objc
        .alloc_nsstring(&String::from_utf8_lossy(&text));
    regs.set_ret_int(ns);
}

/// `(extension in Foundation): String._unconditionallyBridgeFromObjectiveC(_: NSString?) -> String`.
/// x0 = NSString? (nil allowed); the 16-byte String value returns in x0/x1.
pub fn s_swift_string_bridge_from_objectivec(env: &mut Environment, regs: &mut Regs) {
    let text = if regs.x[0] >= 0x10000 {
        crate::state(env).objc.read_nsstring(regs.x[0])
    } else {
        None
    };
    let words = match text.as_deref() {
        Some(text) if !text.is_empty() => {
            swift_string_words(text.as_bytes()).unwrap_or_else(swift_empty_string_words)
        }
        _ => swift_empty_string_words(),
    };
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

/// `DispatchQueue.WorkItemFlags.barrier` — OptionSet rawValue `1 << 0`,
/// returned indirectly through x8.
pub fn s_swift_dispatch_workitem_flags_barrier(_env: &mut Environment, regs: &mut Regs) {
    let out = regs.x[8];
    if out != 0 {
        // SAFETY: x8 is the caller's 8-byte WorkItemFlags result buffer.
        unsafe { crate::guest_write_u64(out, 1) };
    }
    regs.x[0] = out;
    regs.x[8] = out;
}

/// `extension Dispatch: DispatchQueue.async(group:qos:flags:execute:)`.
/// Self is the queue in x20; x0 = DispatchGroup? (nil), x1 = DispatchQoS*
/// (indirect), x2 = WorkItemFlags* (indirect), x3 = execute block. QoS/flags
/// are ignored (all work drains on the main queue); the block is queued
/// exactly like `dispatch_async`.
pub fn s_swift_dispatch_queue_async_group(env: &mut Environment, regs: &mut Regs) {
    let queue = regs.x[20];
    let block = regs.x[3];
    if block >= 0x10000 {
        let mut r = Regs::new();
        r.x[0] = if queue != 0 {
            queue
        } else {
            crate::state(env).dispatch.main_queue_ptr
        };
        r.x[1] = block;
        crate::dispatch_pthread::s_dispatch_async(env, &mut r);
    }
    regs.set_ret_int(0);
}

/// First CVarArg word of a variadic `String(format:)` call. The compiler
/// builds a heap box/array whose layout is `{ 16-byte header, count,
/// capacity, ... }`; element 0 sits at +0x20 in the shape BiliBili emits.
fn swift_first_cvararg(env: &Environment, args: GuestUSize) -> Option<u64> {
    if args == 0 || !env.memory.is_mapped(args, 0x28) {
        return None;
    }
    // SAFETY: the checked range covers the array header and element 0.
    Some(unsafe { crate::guest_read_u64(args + 0x20) })
}

/// `(extension in Foundation): String.init(format: String, _ arguments: CVarArg...)`
/// and `String.init(format: String, arguments: [CVarArg])`.
///
/// Only integer conversions (`d/i/u/x/X/o/c`, with any length modifier) are
/// formatted, from the first CVarArg word; other conversions are copied
/// verbatim because their CVarArg payloads are not modelled yet.
pub fn s_swift_string_format(env: &mut Environment, regs: &mut Regs) {
    let format = swift_string_contents(env, regs.x[0], regs.x[1]).unwrap_or_default();
    let args = regs.x[2];
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while i < format.len() {
        let byte = format[i];
        if byte != b'%' {
            out.push(byte);
            i += 1;
            continue;
        }
        if i + 1 < format.len() && format[i + 1] == b'%' {
            out.push(b'%');
            i += 2;
            continue;
        }
        let start = i;
        // Skip the '%'.
        i += 1;
        // Flags.
        while i < format.len() && matches!(format[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
            i += 1;
        }
        // Width (including `*`).
        if i < format.len() && format[i] == b'*' {
            i += 1;
        }
        while i < format.len() && format[i].is_ascii_digit() {
            i += 1;
        }
        // Precision.
        if i < format.len() && format[i] == b'.' {
            i += 1;
            if i < format.len() && format[i] == b'*' {
                i += 1;
            }
            while i < format.len() && format[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Length modifiers: hh, h, ll, l, j, z, t, L, q.
        if i < format.len() && matches!(format[i], b'h' | b'l' | b'j' | b'z' | b't' | b'L' | b'q') {
            let first = format[i];
            i += 1;
            if (first == b'h' || first == b'l') && i < format.len() && format[i] == first {
                i += 1;
            }
        }
        if i >= format.len() {
            out.extend_from_slice(&format[start..]);
            break;
        }
        let conv = format[i];
        let spec = format[start..=i].to_vec();
        i += 1;
        match conv {
            b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'c' => {
                let value = swift_first_cvararg(env, args).unwrap_or(0);
                let piece = match conv {
                    b'x' => format!("{value:x}"),
                    b'X' => format!("{value:X}"),
                    b'o' => format!("{value:o}"),
                    b'c' => char::from(value as u8).to_string(),
                    b'd' | b'i' => format!("{}", value as i64),
                    _ => format!("{value}"),
                };
                out.extend_from_slice(piece.as_bytes());
            }
            _ => out.extend_from_slice(&spec),
        }
    }
    let words = swift_string_words(&out).unwrap_or_else(swift_empty_string_words);
    regs.x[0] = words[0];
    regs.x[1] = words[1];
}

pub fn register(table: &mut Vec<(&'static str, HostFn)>) {
    // `(extension in Swift): Swift.Hasher.init()`.
    table.push(("$ss6HasherVABycfc", s_hasher_init));
    table.push(("$ss6HasherVABycfC", s_hasher_init));
    // `(extension in Swift): Swift.Hasher.init(_seed: Swift.Int)`.
    table.push(("$ss6HasherV5_seedABSi_tcfC", s_hasher_init_seed));
    // `(extension in Swift): Swift.Hasher.combine(Swift.UInt) -> ()`.
    table.push(("$ss6HasherV8_combineyySuF", s_hasher_combine));
    table.push(("$ss6HasherV9_finalizeSiyF", s_hasher_finalize));
    // Swift 5.9+ manglings of the same Hasher entry points (this app imports
    // both forms across its modules).
    table.push(("$ss6HasherV8finalizeSiyF", s_hasher_finalize));
    for sel in [
        "$ss6HasherV8_combineyys6UInt64VF",
        "$ss6HasherV8_combineyys6UInt32VF",
        "$ss6HasherV8_combineyys6UInt16VF",
        "$ss6HasherV8_combineyys5UInt8VF",
    ] {
        table.push((sel, s_hasher_combine));
    }
    table.push(("$ss6HasherV7combine5bytesySW_tF", s_hasher_combine_bytes));
    table.push(("$sSS4hash4intoys6HasherVz_tF", s_swift_string_hash_into));
    table.push((
        "$ss27_stringCompareWithSmolCheck__9expectingSbs11_StringGutsV_ADs01_G16ComparisonResultOtF",
        s_swift_string_compare_with_smol_check,
    ));
    table.push((
        "$sSD10FoundationE36_unconditionallyBridgeFromObjectiveCySDyxq_GSo12NSDictionaryCSgFZ",
        s_swift_dictionary_bridge_from_nsdictionary,
    ));
    table.push((
        "$ss18_DictionaryStorageC8allocate8capacityAByxq_GSi_tFZ",
        s_swift_dictionary_storage_allocate,
    ));
    table.push((
        "$ss18_DictionaryStorageC4copy8originalAByxq_Gs05__RawaB0C_tFZ",
        s_swift_dictionary_storage_copy,
    ));
    table.push((
        "$ss18_DictionaryStorageC6resize8original8capacity4moveAByxq_Gs05__RawaB0C_SiSbtFZ",
        s_swift_dictionary_storage_resize,
    ));
    // `(extension in Foundation): Swift.StringProtocol.components<A where
    // A: Swift.StringProtocol>(separatedBy: A) -> [Swift.String]`.
    table.push((
        "$sSy10FoundationE10components11separatedBySaySSGqd___tSyRd__lF",
        s_swift_components_separated_by,
    ));
    // `(extension in Swift): Swift.String.append(Swift.String) -> ()`.
    table.push(("$sSS6appendyySSF", s_swift_string_append));
    // `(extension in Swift): Swift.String.init<Subject>(describing: Subject)`.
    table.push(("$sSS10describingSSx_tclufC", s_swift_string_describing));
    // `(extension in Swift): Swift.CustomStringConvertible.description.getter`
    // resilient method dispatch thunk.
    table.push((
        "$ss23CustomStringConvertibleP11descriptionSSvgTj",
        s_swift_custom_string_convertible_description,
    ));
    // `(extension in Foundation): Swift.String.(Encoding).type metadata accessor`.
    table.push((
        "$sSS10FoundationE8EncodingVMa",
        s_swift_string_encoding_metadata,
    ));
    // Value-witness trampolines for HLE-built struct metadata (see
    // `synthetic_struct_metadata`); the guest reaches these through the
    // metadata's value witness table, never by symbol name.
    table.push((SWIFT_VWT_INIT_BUFFER, s_swift_vwt_init_buffer));
    table.push((SWIFT_VWT_DESTROY, s_swift_vwt_destroy));
    table.push((SWIFT_VWT_INIT_COPY, s_swift_vwt_init_copy));
    table.push((SWIFT_VWT_ASSIGN_COPY, s_swift_vwt_assign_copy));
    table.push((SWIFT_VWT_INIT_TAKE, s_swift_vwt_init_take));
    table.push((SWIFT_VWT_ASSIGN_TAKE, s_swift_vwt_assign_take));
    table.push((SWIFT_VWT_GET_ENUM_TAG, s_swift_vwt_get_enum_tag));
    table.push((SWIFT_VWT_STORE_ENUM_TAG, s_swift_vwt_store_enum_tag));

    // ---- libswiftCore runtime (Swift ABI names) ----
    table.push(("swift_allocObject", s_swift_alloc_object));
    table.push(("swift_allocObjectAssociatedType", s_swift_alloc_object));
    table.push(("swift_retain", s_swift_retain));
    table.push(("swift_retain_n", s_swift_retain_n));
    table.push(("swift_release", s_swift_release));
    table.push(("swift_release_n", s_swift_release_n));
    table.push(("swift_unownedRetain", s_swift_unowned_retain));
    table.push(("swift_unownedRetain_n", s_swift_unowned_retain_n));
    table.push(("swift_unownedRelease", s_swift_unowned_release));
    table.push(("swift_unownedRelease_n", s_swift_unowned_release_n));
    table.push(("swift_unknownObjectRetain", s_swift_unknown_retain));
    table.push(("swift_unknownObjectRetain_n", s_swift_unknown_retain_n));
    table.push(("swift_unknownObjectRelease", s_swift_unknown_release));
    table.push(("swift_unknownObjectRelease_n", s_swift_unknown_release_n));
    table.push(("swift_bridgeObjectRetain", s_swift_bridge_retain));
    table.push(("swift_bridgeObjectRetain_n", s_swift_bridge_retain_n));
    table.push(("swift_bridgeObjectRelease", s_swift_bridge_release));
    table.push(("swift_bridgeObjectRelease_n", s_swift_bridge_release_n));
    table.push(("swift_bridgeObjectRetainInPlace", s_swift_bridge_retain));
    table.push(("swift_bridgeObjectReleaseInPlace", s_swift_bridge_release));
    table.push(("swift_allocError", s_swift_alloc_error));
    table.push(("swift_willThrow", s_swift_will_throw));
    table.push(("swift_errorRelease", s_swift_error_release));
    table.push(("swift_errorRetain", s_swift_error_retain));
    table.push(("swift_slowAlloc", s_swift_slow_alloc));
    table.push(("swift_slowDealloc", s_swift_slow_dealloc));
    table.push(("swift_task_alloc", s_swift_task_alloc));
    table.push(("swift_task_dealloc", s_swift_task_dealloc));
    table.push(("swift_once", s_swift_once));
    table.push(("swift_getTypeByMangledNameInContext", s_swift_type_by_name));
    table.push((
        "swift_getTypeByMangledNameInMetadataState",
        s_swift_type_by_name,
    ));
    table.push(("swift_getTypeByMangledName", s_swift_type_by_name));
    table.push(("swift_checkMetadataState", s_swift_check_metadata));
    table.push(("swift_conformsToProtocol", s_swift_conforms_to_protocol));
    table.push(("swift_getWitnessTable", s_swift_get_witness_table));
    table.push(("swift_allocBox", s_swift_alloc_box));
    table.push(("swift_projectBox", s_swift_project_box));
    table.push(("swift_deallocBox", s_swift_dealloc_box));
    table.push(("swift_allocEmptyBox", s_swift_alloc_box));

    // ---- full runtime surface (casts, enums, metadata, exclusivity) ----
    table.push(("swift_dynamicCast", s_swift_dynamic_cast));
    table.push(("swift_dynamicCastClass", s_swift_dynamic_cast_class));
    table.push(("swift_dynamicCastClassUnconditional", s_swift_dynamic_cast_class));
    table.push(("swift_dynamicCastUnknownClass", s_swift_dynamic_cast_unknown_class));
    table.push(("swift_dynamicCastUnknownClassUnconditional", s_swift_dynamic_cast_unknown_class));
    table.push(("swift_dynamicCastObjCClass", s_swift_dynamic_cast_objc_class));
    table.push(("swift_dynamicCastObjCClassUnconditional", s_swift_dynamic_cast_objc_class_unconditional));
    table.push(("swift_dynamicCastMetatype", s_swift_dynamic_cast_metatype));
    table.push(("swift_dynamicCastMetatypeUnconditional", s_swift_dynamic_cast_metatype_unconditional));
    table.push(("swift_getEnumCaseMultiPayload", s_swift_get_enum_case_multi));
    table.push(("swift_storeEnumTagMultiPayload", s_swift_store_enum_tag_multi));
    table.push(("swift_getEnumTagSinglePayload", s_swift_get_enum_tag_single));
    table.push(("swift_storeEnumTagSinglePayload", s_swift_store_enum_tag_single));
    table.push(("swift_getTupleTypeMetadata", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadataInContext", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadataInMetadataState", s_swift_get_tuple_metadata));
    table.push(("swift_getTupleTypeMetadata2", s_swift_get_tuple_metadata2));
    table.push(("swift_getTupleTypeMetadata3", s_swift_get_tuple_metadata3));
    table.push(("swift_getFunctionTypeMetadata", s_swift_get_function_metadata));
    table.push(("swift_getFunctionTypeMetadataInContext", s_swift_get_function_metadata));
    table.push(("swift_getGenericMetadata", s_swift_get_generic_metadata));
    table.push(("swift_getSingletonMetadata", s_swift_get_singleton_metadata));
    table.push(("swift_getForeignTypeMetadata", s_swift_get_foreign_metadata));
    table.push(("swift_getAssociatedTypeWitness", s_swift_get_associated_type_witness));
    table.push(("swift_getAssociatedConformanceWitness", s_swift_get_associated_conformance_witness));
    table.push(("swift_getOpaqueTypeMetadata", s_swift_get_opaque_metadata));
    table.push(("swift_getOpaqueTypeConformance2", s_swift_get_opaque_conformance));
    table.push(("swift_getObjCClassMetadata", s_swift_get_objc_class_metadata));
    table.push(("swift_getObjCClassFromMetadata", s_swift_get_objc_class_from_metadata));
    table.push(("swift_getObjCClassFromObject", s_swift_get_objc_class_from_object));
    table.push(("swift_conformsToProtocol2", s_swift_conforms_to_protocol2));
    table.push(("swift_initStaticObject", s_swift_init_static_object));
    table.push(("swift_initStackObject", s_swift_init_stack_object));
    table.push(("swift_setDeallocating", s_swift_set_deallocating));
    table.push(("swift_deallocClassInstance", s_swift_dealloc_class_instance));
    table.push(("swift_deallocPartialClassObject", s_swift_dealloc_partial_class_object));
    table.push(("swift_beginAccess", s_swift_begin_access));
    table.push(("swift_endAccess", s_swift_end_access));
    table.push(("swift_modifyAccess", s_swift_modify_access));
    table.push(("swift_arrayInitWithCopy", s_swift_array_init_copy));
    table.push(("swift_arrayInitWithTakeFrontToBack", s_swift_array_init_take));
    table.push(("swift_arrayInitWithTakeBackToFront", s_swift_array_init_take));
    table.push(("swift_arrayDestroy", s_swift_array_destroy));

    // ---- Swift overlay value types / Dispatch overlay ----
    // (Type-metadata accessors themselves are resolved by `family_resolve`.)
    table.push(("$s10Foundation4UUIDVACycfC", s_swift_uuid_init));
    table.push((
        "$s10Foundation4UUIDV10uuidStringSSvg",
        s_swift_uuid_uuid_string,
    ));
    table.push(("$s10Foundation4UUIDV2eeoiySbAC_ACtFZ", s_swift_uuid_equal));
    table.push(("$sSS9hashValueSivg", s_swift_string_hash_value));
    table.push((
        "$sSS10FoundationE6format_S2Sh_s7CVarArg_pdtcfC",
        s_swift_string_format,
    ));
    table.push((
        "$sSS10FoundationE6format9argumentsS2Sh_Says7CVarArg_pGhtcfC",
        s_swift_string_format,
    ));
    table.push((
        "$s8Dispatch0A3QoSV10backgroundACvgZ",
        s_swift_dispatch_qos_background,
    ));
    table.push((
        "$s8Dispatch0A3QoSV7utilityACvgZ",
        s_swift_dispatch_qos_utility,
    ));
    table.push((
        "$s8Dispatch0A3QoSV7defaultACvgZ",
        s_swift_dispatch_qos_default,
    ));
    table.push((
        "$s8Dispatch0A3QoSV13userInitiatedACvgZ",
        s_swift_dispatch_qos_user_initiated,
    ));
    table.push((
        "$s8Dispatch0A3QoSV15userInteractiveACvgZ",
        s_swift_dispatch_qos_user_interactive,
    ));
    table.push((
        "$s8Dispatch0A3QoSV11unspecifiedACvgZ",
        s_swift_dispatch_qos_unspecified,
    ));
    table.push((
        "$s8Dispatch0A3QoSV0B6SClassO10backgroundyA2EmFWC",
        s_swift_dispatch_qosclass_background,
    ));
    table.push((
        "$s8Dispatch0A3QoSV0B6SClassO7utilityyA2EmFWC",
        s_swift_dispatch_qosclass_utility,
    ));
    table.push((
        "$s8Dispatch0A3QoSV0B6SClassO7defaultyA2EmFWC",
        s_swift_dispatch_qosclass_default,
    ));
    table.push((
        "$s8Dispatch0A3QoSV0B6SClassO13userInitiatedyA2EmFWC",
        s_swift_dispatch_qosclass_user_initiated,
    ));
    table.push((
        "$s8Dispatch0A3QoSV0B6SClassO15userInteractiveyA2EmFWC",
        s_swift_dispatch_qosclass_user_interactive,
    ));
    table.push((
        "$s8Dispatch0A3QoSV8qosClassAC0B6SClassOvg",
        s_swift_dispatch_qos_class,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE10AttributesV10concurrentAEvgZ",
        s_swift_dispatch_attributes_concurrent,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE20AutoreleaseFrequencyO7inherityA2EmFWC",
        s_swift_dispatch_autorelease_inherit,
    ));
    table.push(("$s8Dispatch0A4TimeV3nowACyFZ", s_swift_dispatch_time_now));
    table.push((
        "$s8Dispatch0A4TimeV13distantFutureACvgZ",
        s_swift_dispatch_time_distant_future,
    ));
    table.push((
        "$s8Dispatch0A4TimeV17uptimeNanosecondss6UInt64Vvg",
        s_swift_dispatch_time_uptime_nanos,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE4mainABvgZ",
        s_swift_dispatch_queue_main,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE6global3qosAbC0D3QoSV0G6SClassO_tFZ",
        s_swift_dispatch_queue_global,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE5labelSSvg",
        s_swift_dispatch_queue_label,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE5label3qos10attributes20autoreleaseFrequency6targetABSS_AC0D3QoSVAbCE10AttributesVAbCE011AutoreleaseI0OABSgtcfC",
        s_swift_dispatch_queue_init,
    ));
    table.push((
        "$ss11CommandLineO4argcs5Int32VvgZ",
        s_swift_commandline_argc,
    ));
    table.push((
        "$ss11CommandLineO10unsafeArgvSpySpys4Int8VGSgGvgZ",
        s_swift_commandline_argv,
    ));
    table.push((
        "$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF",
        s_swift_string_bridge_to_objectivec,
    ));
    table.push((
        "$sSS10FoundationE36_unconditionallyBridgeFromObjectiveCySSSo8NSStringCSgFZ",
        s_swift_string_bridge_from_objectivec,
    ));
    table.push((
        "$s8Dispatch0A13WorkItemFlagsV7barrierACvgZ",
        s_swift_dispatch_workitem_flags_barrier,
    ));
    table.push((
        "$sSo17OS_dispatch_queueC8DispatchE5async5group3qos5flags7executeySo0a1_b1_F0CSg_AC0D3QoSVAC0D13WorkItemFlagsVyyXBtF",
        s_swift_dispatch_queue_async_group,
    ));
}

// ---------------------------------------------------------------------------
// Real Swift runtime loading.
//
// Rather than hand-wiring every `swift_*` entry point, the emulator prefers
// the *real* Swift standard library: the Swift Android SDK ships
// `libswiftCore.so` for arm64 and it exports the same runtime entry points
// guest code imports (`swift_allocObject`, `swift_retain`, ...). When such a
// library is present we dlopen it and forward the calls; the built-in shims
// stay for setups that do not bundle one. Guest code runs natively and
// memory is identity-mapped, so pointers pass both ways unchanged, and both
// sides use the Swift calling convention for these entry points.
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Symbol -> host function pointer of the loaded Swift runtime.
static RT_SYMBOLS: OnceLock<Mutex<HashMap<&'static str, usize>>> = OnceLock::new();

/// One-time search status (logged once at session start).
static RT_STATUS: OnceLock<String> = OnceLock::new();

fn rt_symbols() -> &'static Mutex<HashMap<&'static str, usize>> {
    RT_SYMBOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

extern "C" {
    fn dlopen(path: *const core::ffi::c_char, flags: i32) -> *mut core::ffi::c_void;
    fn dlsym(
        handle: *mut core::ffi::c_void,
        symbol: *const core::ffi::c_char,
    ) -> *mut core::ffi::c_void;
}

const RTLD_NOW: i32 = 2;
const RTLD_GLOBAL: i32 = 0x100;

/// Entry points forwarded to the real runtime when available. These carry
/// Swift object/reference semantics, so they must all come from the same
/// runtime (mixing built-in and real refcounting would corrupt objects).
const FORWARDED: [&str; 7] = [
    "swift_allocObject",
    "swift_retain",
    "swift_release",
    "swift_bridgeObjectRetain",
    "swift_bridgeObjectRelease",
    "swift_unknownObjectRetain",
    "swift_unknownObjectRelease",
];

/// Search for and load a Swift runtime. Idempotent; called at session start.
/// Sources, in order: `I2D64_SWIFT_RUNTIME_DIR`, the directory of the
/// running library, and `/data/local/tmp/i2d64-swift`.
pub fn init_runtime() -> String {
    RT_STATUS
        .get_or_init(|| {
            let mut dirs: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(d) = std::env::var("I2D64_SWIFT_RUNTIME_DIR") {
                dirs.push(std::path::PathBuf::from(d));
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(d) = exe.parent() {
                    dirs.push(d.to_path_buf());
                }
            }
            dirs.push(std::path::PathBuf::from("/data/local/tmp/i2d64-swift"));

            for dir in &dirs {
                for lib in ["libswiftCore.so", "libswiftCore.dylib"] {
                    let path = dir.join(lib);
                    let cpath =
                        std::ffi::CString::new(path.to_string_lossy().as_bytes()).unwrap_or_default();
                    let handle = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW | RTLD_GLOBAL) };
                    if handle.is_null() {
                        continue;
                    }
                    let mut found = 0usize;
                    {
                        let mut map = rt_symbols().lock().unwrap_or_else(|e| e.into_inner());
                        for sym in FORWARDED {
                            let csym = std::ffi::CString::new(sym).unwrap_or_default();
                            let ptr = unsafe { dlsym(handle, csym.as_ptr()) };
                            if !ptr.is_null() {
                                map.insert(sym, ptr as usize);
                                found += 1;
                            }
                        }
                    }
                    let status = format!(
                        "swift runtime loaded from {} ({}/{} entry points)",
                        path.display(),
                        found,
                        FORWARDED.len()
                    );
                    i2d64_log::log_info!("{status}");
                    return status;
                }
            }
            let status =
                "swift runtime: built-in implementation (full ABI surface)".to_string();
            i2d64_log::log_info!("{status}");
            status
        })
        .clone()
}

/// Forward a call to the loaded runtime. Guest integer/pointer arguments
/// pass through unchanged (identity-mapped memory, same register convention
/// for these entry points on both sides). Returns false when there is no
/// runtime entry for `name`; the caller then runs the built-in fallback.
pub fn try_forward_rt(name: &str, regs: &mut Regs) -> bool {
    let target = {
        let map = rt_symbols().lock().unwrap_or_else(|e| e.into_inner());
        map.get(name).copied()
    };
    let Some(target) = target else {
        return false;
    };
    let f: extern "C" fn(u64, u64, u64, u64) -> u64 = unsafe { std::mem::transmute(target) };
    let ret = f(
        regs.arg_int(0),
        regs.arg_int(1),
        regs.arg_int(2),
        regs.arg_int(3),
    );
    regs.set_ret_int(ret);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2d64_core::memory::{guest_malloc, PROT_NONE};
    use i2d64_core::settings::Settings;

    /// Reference values from an independent SipHash-1-3 implementation
    /// (`compress` the tail-and-count word, `v2 ^= 0xff`, three final rounds).
    #[test]
    fn finalize_of_a_fresh_hasher_matches_siphash_1_3() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift.execution_seed = (3, 4);
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        for (index, word) in hasher_state((3, 4), None).iter().enumerate() {
            unsafe { crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word) };
        }
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0xe26d_4708_ece5_8da5);
    }

    #[test]
    fn finalize_after_one_combined_word_matches_siphash_1_3() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift.execution_seed = (3, 4);
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        for (index, word) in hasher_state((3, 4), None).iter().enumerate() {
            unsafe { crate::guest_write_u64(hasher + 8 + index as GuestUSize * 8, *word) };
        }
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        regs.x[1] = 1;
        s_hasher_combine(&mut env, &mut regs);
        regs.x[0] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0xd0b1_0525_aa5e_7773);
    }

    #[test]
    fn finalize_of_a_null_hasher_returns_zero() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn seeded_state_mixes_only_the_first_execution_seed_word() {
        let state = hasher_state((0x1111, 0x2222), Some(0x0f0f));
        assert_eq!(state[0], SIPHASH_V0 ^ 0x1111 ^ 0x0f0f);
        assert_eq!(state[1], SIPHASH_V1 ^ 0x2222);
        assert_eq!(state[2], SIPHASH_V2 ^ 0x1111 ^ 0x0f0f);
        assert_eq!(state[3], SIPHASH_V3 ^ 0x2222);
        assert_eq!(&state[4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn unseeded_state_uses_the_execution_seed_verbatim() {
        assert_eq!(
            hasher_state((7, 9), None),
            [
                SIPHASH_V0 ^ 7,
                SIPHASH_V1 ^ 9,
                SIPHASH_V2 ^ 7,
                SIPHASH_V3 ^ 9,
                0,
                0,
                0,
                0
            ]
        );
    }

    #[test]
    fn initializer_writes_a_complete_hasher_into_the_return_slot() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift = SwiftState::with_seed((0x51, 0x52));

        let slot = guest_malloc(HASHER_SIZE as GuestUSize).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = slot;
        regs.x[0] = 0xabcd;
        s_hasher_init_seed(&mut env, &mut regs);

        assert_eq!(regs.x[0], slot, "the initializer returns its return slot");
        let expected = hasher_state((0x51, 0x52), Some(0xabcd));
        unsafe {
            assert_eq!(crate::guest_read_u64(slot), 0, "_TailBuffer starts empty");
            for (index, word) in expected.iter().enumerate() {
                assert_eq!(
                    crate::guest_read_u64(slot + 8 + index as GuestUSize * 8),
                    *word
                );
            }
        }
    }

    fn combine_into(state: &mut [u64; 8], buffer: &mut u64, value: u64) {
        let (next, chunk) = tail_buffer_append(*buffer, value);
        compress(state, chunk);
        *buffer = next;
    }

    #[test]
    fn a_whole_word_is_compressed_and_counted() {
        let mut state = hasher_state((3, 4), None);
        let mut buffer = 0u64;
        combine_into(&mut state, &mut buffer, 0x1122_3344_5566_7788);
        assert_eq!(buffer, 8u64 << 56, "one word buffered");
    }

    #[test]
    fn a_partial_tail_is_joined_and_compressed() {
        let (buffer, chunk) = tail_buffer_append(0, 0xAB);
        assert_eq!(buffer, 8u64 << 56);
        assert_eq!(chunk, 0xAB);

        // A byte-level combine leaves one tail byte behind (`count & 7 == 1`):
        let partial = (1u64 << 56) | 0xAB;
        let (buffer, chunk) = tail_buffer_append(partial, 0xCD);
        assert_eq!(chunk, 0xCDAB, "tail is joined below the new word");
        assert_eq!(buffer >> 56, 9, "eight more bytes accounted for");
        assert_eq!(buffer & 0xFF, 0, "no spill-over from a one-byte shift");
    }

    #[test]
    fn combine_follows_the_swift_tail_buffer_schedule() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        crate::state(&mut env).swift = SwiftState::with_seed((0x10, 0x20));

        let hasher = guest_malloc(HASHER_SIZE as GuestUSize).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = hasher;
        s_hasher_init(&mut env, &mut regs);

        let mut expected_state = hasher_state((0x10, 0x20), None);
        let mut expected_buffer = 0u64;
        for value in [1u64, 2, 3, 4, 5, 6, 7, 8, 9] {
            regs.x[0] = hasher;
            regs.x[1] = value;
            s_hasher_combine(&mut env, &mut regs);
            combine_into(&mut expected_state, &mut expected_buffer, value);
        }

        unsafe {
            assert_eq!(crate::guest_read_u64(hasher), expected_buffer);
            assert_eq!(expected_buffer >> 56, 72, "nine words, one spilled byte");
            for (index, word) in expected_state.iter().enumerate() {
                assert_eq!(
                    crate::guest_read_u64(hasher + 8 + index as GuestUSize * 8),
                    *word
                );
            }
        }
    }

    #[test]
    fn combine_ignores_a_null_hasher() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = 1;
        s_hasher_combine(&mut env, &mut regs);
    }

    #[test]
    fn initializer_reports_a_missing_return_slot_instead_of_faulting() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        // Two pages reserved but not committed: plenty of address space, no
        // backing storage, so the return slot must be rejected.
        let base = env
            .memory
            .reserve(0x1_4000_0000, 0x2000, PROT_NONE as u64, "swift-test")
            .expect("reserve scratch region");
        let mut regs = Regs::new();
        regs.x[8] = base;
        s_hasher_init(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    // ---- Swift String / Array values -------------------------------------

    /// Store an encoded Swift `String` value at a fresh guest cell.
    fn swift_string_value(text: &str) -> GuestUSize {
        let words = swift_string_words(text.as_bytes()).expect("encode Swift string");
        let cell = guest_malloc(16).to_bits();
        unsafe {
            crate::guest_write_u64(cell, words[0]);
            crate::guest_write_u64(cell + 8, words[1]);
        }
        cell
    }

    /// Read a `[String]` value the way the guest's inlined `Array` code does:
    /// count at +16, `(capacity << 1)` at +24, elements at +32.
    fn string_array_contents(env: &mut Environment, storage: GuestUSize) -> Vec<String> {
        assert_ne!(storage, 0, "components returned a null array");
        let base = swift_untagged(storage);
        let count = swift_read_u64(base + 16).expect("array count") as usize;
        let capacity_and_flags = swift_read_u64(base + 24).expect("capacity word");
        assert_eq!(capacity_and_flags >> 1, count as u64);
        assert_eq!(capacity_and_flags & 1, 0, "String is not bridged verbatim");
        (0..count)
            .map(|index| {
                let element = base
                    + SWIFT_ARRAY_HEADER_SIZE
                    + index as GuestUSize * SWIFT_ARRAY_STRING_STRIDE;
                let bytes = read_swift_string(env, element).expect("array element is a String");
                String::from_utf8(bytes).expect("UTF-8")
            })
            .collect()
    }

    /// Call the `components(separatedBy:)` HLE entry point with the Swift
    /// generic ABI: x0 = &separatedBy, x20 = &self.
    fn components(env: &mut Environment, text: &str, separator: &str) -> Vec<String> {
        let self_value = swift_string_value(text);
        let separator_value = swift_string_value(separator);
        let mut regs = Regs::new();
        regs.x[20] = self_value;
        regs.x[0] = separator_value;
        s_swift_components_separated_by(env, &mut regs);
        string_array_contents(env, regs.x[0])
    }

    #[test]
    fn swift_strings_round_trip_through_small_and_immortal_forms() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());

        // The literal "/" is a one-byte small string: count 1, ASCII bit set.
        assert_eq!(
            swift_string_words(b"/").unwrap(),
            [0x2f, 0xe100_0000_0000_0000],
            "small-string discriminator and count"
        );

        for text in [
            "",
            "/",
            "abc",
            "123456789012345",
            "1234567890123456",
            "BiliBiliMD/Log.swift",
            "文件/路径/组件名称.swift",
        ] {
            let words = swift_string_words(text.as_bytes()).unwrap();
            let cell = guest_malloc(16).to_bits();
            unsafe {
                crate::guest_write_u64(cell, words[0]);
                crate::guest_write_u64(cell + 8, words[1]);
            }
            assert_eq!(
                read_swift_string(&mut env, cell).as_deref(),
                Some(text.as_bytes()),
                "round trip of {text:?}"
            );
            if text.len() > SWIFT_SMALL_STRING_CAPACITY {
                assert_eq!(
                    words[1] >> 60,
                    0x8,
                    "large strings use the immortal discriminator"
                );
                assert_eq!(words[0] & SWIFT_FLAGS_COUNT_MASK, text.len() as u64);
                assert_ne!(words[0] & SWIFT_FLAGS_IS_TAIL_ALLOCATED, 0);
                let data = (words[1] & SWIFT_OBJECT_ADDRESS_MASK) + SWIFT_STRING_NATIVE_BIAS;
                assert_eq!(
                    unsafe { crate::guest_read(swift_untagged(data), 1)[0] },
                    text.as_bytes()[0]
                );
                assert_eq!(
                    unsafe { crate::guest_read(swift_untagged(data) + text.len() as u64, 1) },
                    vec![0],
                    "immortal strings are NUL-terminated"
                );
            }
        }
    }

    #[test]
    fn components_separated_by_splits_like_nsstring() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());

        assert_eq!(
            components(&mut env, "BiliBiliMD/Log.swift", "/"),
            ["BiliBiliMD", "Log.swift"]
        );
        // Leading, trailing and adjacent separators keep empty components.
        assert_eq!(components(&mut env, "/a//b/", "/"), ["", "a", "", "b", ""]);
        assert_eq!(components(&mut env, "a::b::c", "::"), ["a", "b", "c"]);
        assert_eq!(components(&mut env, "no separator", "/"), ["no separator"]);
        // An empty separator returns the receiver as the single component
        // (what the Foundation overlay's NSString path does).
        assert_eq!(components(&mut env, "abc", ""), ["abc"]);
        assert_eq!(components(&mut env, "a", "a"), ["", ""]);
        assert_eq!(
            components(&mut env, "文件/路径/组件名称.swift", "/"),
            ["文件", "路径", "组件名称.swift"]
        );
        // Every component is a full Swift String: one element whose final
        // component is longer than the 15-byte small-string limit.
        assert_eq!(
            components(&mut env, "prefix/12345678901234567890", "/"),
            ["prefix", "12345678901234567890"]
        );
    }

    #[test]
    fn components_reads_self_from_the_swift_self_register() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let self_value = swift_string_value("left/right");
        let separator_value = swift_string_value("/");
        // The metadata / witness arguments (x1..x4) are ignored.
        let mut regs = Regs::new();
        regs.x[20] = self_value; // swiftself
        regs.x[0] = separator_value; // &separatedBy
        regs.x[1] = 0x1111;
        regs.x[2] = 0x2222;
        regs.x[3] = 0x3333;
        regs.x[4] = 0x4444;
        s_swift_components_separated_by(&mut env, &mut regs);
        assert_eq!(
            string_array_contents(&mut env, regs.x[0]),
            ["left", "right"]
        );
    }

    #[test]
    fn components_with_unreadable_self_returns_a_valid_empty_array() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let separator_value = swift_string_value("/");
        let mut regs = Regs::new();
        regs.x[20] = 0;
        regs.x[0] = separator_value;
        s_swift_components_separated_by(&mut env, &mut regs);
        let contents = string_array_contents(&mut env, regs.x[0]);
        assert!(contents.is_empty());
    }

    #[test]
    fn the_components_symbol_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(
            env.dyld
                .lookup("_$sSy10FoundationE10components11separatedBySaySSGqd___tSyRd__lF")
                .is_some(),
            "the Bilibili crash symbol must resolve to HLE, not the auto-stub"
        );
    }

    // ---- Swift.String.append(_ other: Swift.String) -----------------------

    fn append_call(env: &mut Environment, self_value: GuestUSize, other: &str) {
        let words = swift_string_words(other.as_bytes()).expect("encode append argument");
        let mut regs = Regs::new();
        regs.x[0] = words[0];
        regs.x[1] = words[1];
        regs.x[20] = self_value;
        s_swift_string_append(env, &mut regs);
    }

    fn as_text(env: &mut Environment, value: GuestUSize) -> String {
        String::from_utf8(read_swift_string(env, value).expect("readable String")).expect("UTF-8")
    }

    #[test]
    fn string_append_concatenates_into_the_self_register() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        // The interpolation in ellekit.print: ":" then the String("21").
        let line = swift_string_value(":");
        append_call(&mut env, line, "21");
        assert_eq!(as_text(&mut env, line), ":21");
        // Growing past the 15-byte small-string capacity switches the value
        // to the immortal tail-allocated form.
        append_call(&mut env, line, "/BiliBiliMD/Log.swift");
        assert_eq!(as_text(&mut env, line), ":21/BiliBiliMD/Log.swift");
        // A large `other` (itself an immortal String) decodes from its two
        // register words.
        let large_other = "0123456789abcdefghij";
        let tail = swift_string_value("x");
        append_call(&mut env, tail, large_other);
        assert_eq!(as_text(&mut env, tail), format!("x{large_other}"));
        // An empty append leaves the value unchanged.
        append_call(&mut env, tail, "");
        assert_eq!(as_text(&mut env, tail), format!("x{large_other}"));
    }

    #[test]
    fn string_append_without_a_self_pointer_is_a_no_op() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let mut regs = Regs::new();
        regs.x[0] = 0x3132;
        regs.x[1] = 0xe200_0000_0000_0000;
        regs.x[20] = 0;
        s_swift_string_append(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn the_string_append_symbol_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(
            env.dyld.lookup("_$sSS6appendyySSF").is_some(),
            "the Bilibili crash symbol must resolve to HLE, not the auto-stub"
        );
    }

    // ---- String.init(describing:) -----------------------------------------

    /// A 32-byte `Any` holding `text` inline: three-word value buffer, dynamic
    /// metadata word at +24.
    fn any_container_with_string(text: &str) -> GuestUSize {
        let cell = guest_malloc(32).to_bits();
        let words = swift_string_words(text.as_bytes()).expect("encode String");
        let metadata = dummy_for(b"SS");
        unsafe {
            crate::guest_write_u64(cell, words[0]);
            crate::guest_write_u64(cell + 8, words[1]);
            crate::guest_write_u64(cell + 16, 0);
            crate::guest_write_u64(cell + 24, metadata);
        }
        cell
    }

    fn describing_call(
        env: &mut Environment,
        subject_metadata: GuestUSize,
        instance: GuestUSize,
    ) -> String {
        let mut regs = Regs::new();
        regs.x[0] = instance;
        regs.x[1] = subject_metadata;
        s_swift_string_describing(env, &mut regs);
        string_from_words(env, [regs.x[0], regs.x[1]])
    }

    #[test]
    fn describing_reads_the_value_out_of_an_any_container() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        assert!(swift_any_metadata_symbol("_$sypN"));
        let container = any_container_with_string("hello");
        assert_eq!(
            describing_call(&mut env, dummy_for(b"yp"), container),
            "hello"
        );
    }

    #[test]
    fn describing_formats_an_any_wrapped_primitive() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        // Int(21) boxed in Any: 8-byte value inline, Int metadata at +24.
        let cell = guest_malloc(32).to_bits();
        unsafe {
            crate::guest_write_u64(cell, 21);
            crate::guest_write_u64(cell + 8, 0);
            crate::guest_write_u64(cell + 16, 0);
            crate::guest_write_u64(cell + 24, dummy_for(b"Si"));
        }
        assert_eq!(describing_call(&mut env, dummy_for(b"yp"), cell), "21");
    }

    #[test]
    fn describing_formats_a_concrete_subject() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let value = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(value, 7) };
        assert_eq!(describing_call(&mut env, dummy_for(b"Si"), value), "7");
        let string = swift_string_value("abc");
        assert_eq!(describing_call(&mut env, dummy_for(b"SS"), string), "abc");
    }

    #[test]
    fn describing_an_unknown_subject_returns_an_empty_string() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let value = guest_malloc(8).to_bits();
        assert_eq!(
            describing_call(&mut env, dummy_for(b"gen:unknown"), value),
            ""
        );
    }

    #[test]
    fn the_describing_initializer_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(env.dyld.lookup("_$sSS10describingSSx_tclufC").is_some());
    }

    // ---- CustomStringConvertible.description dispatch thunk ----------------

    fn string_from_words(env: &mut Environment, words: [u64; 2]) -> String {
        let cell = guest_malloc(16).to_bits();
        unsafe {
            crate::guest_write_u64(cell, words[0]);
            crate::guest_write_u64(cell + 8, words[1]);
        }
        let bytes = read_swift_string(env, cell).expect("result is a Swift String");
        String::from_utf8(bytes).expect("UTF-8")
    }

    fn description_call(
        env: &mut Environment,
        metadata: GuestUSize,
        witness_table: GuestUSize,
        self_ptr: GuestUSize,
    ) -> String {
        let mut regs = Regs::new();
        regs.x[0] = metadata;
        regs.x[1] = witness_table;
        regs.x[20] = self_ptr;
        s_swift_custom_string_convertible_description(env, &mut regs);
        string_from_words(env, [regs.x[0], regs.x[1]])
    }

    #[test]
    fn primitive_type_metadata_symbols_are_recognized() {
        assert_eq!(
            swift_primitive_from_metadata_symbol("_$sSiN"),
            Some(SwiftPrimitive::Int64)
        );
        assert_eq!(
            swift_primitive_from_metadata_symbol("_$sSdN"),
            Some(SwiftPrimitive::Double)
        );
        assert_eq!(
            swift_primitive_from_metadata_symbol("_$sSSN"),
            Some(SwiftPrimitive::String)
        );
        assert_eq!(
            swift_primitive_from_metadata_symbol("_$ss5Int64VN"),
            Some(SwiftPrimitive::Int64)
        );
        assert_eq!(
            swift_primitive_from_metadata_symbol("_$sSqN"),
            None,
            "Optional is not a primitive this HLE describes"
        );
    }

    #[test]
    fn description_of_stdlib_primitives_is_synthesized() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());

        let value = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(value, 21) };
        assert_eq!(description_call(&mut env, dummy_for(b"Si"), 0, value), "21");
        unsafe { crate::guest_write_u64(value, (-7i64) as u64) };
        assert_eq!(description_call(&mut env, dummy_for(b"Si"), 0, value), "-7");

        unsafe { crate::guest_write_u64(value, 1) };
        assert_eq!(
            description_call(&mut env, dummy_for(b"Sb"), 0, value),
            "true"
        );
        unsafe { crate::guest_write_u64(value, 0) };
        assert_eq!(
            description_call(&mut env, dummy_for(b"Sb"), 0, value),
            "false"
        );

        unsafe { crate::guest_write_u64(value, 1.5f64.to_bits()) };
        assert_eq!(
            description_call(&mut env, dummy_for(b"Sd"), 0, value),
            "1.5"
        );
        unsafe { crate::guest_write_u64(value, 2.0f64.to_bits()) };
        assert_eq!(
            description_call(&mut env, dummy_for(b"Sd"), 0, value),
            "2.0"
        );
    }

    #[test]
    fn description_of_a_string_is_the_string_itself() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let value = swift_string_value("hello");
        assert_eq!(
            description_call(&mut env, dummy_for(b"SS"), 0, value),
            "hello"
        );
    }

    #[test]
    fn description_without_a_known_witness_returns_an_empty_string() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let self_value = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(self_value, 5) };
        // Neither metadata nor witness table is for a primitive, and the
        // dummy witness block is not real guest data, so no dispatch happens.
        assert_eq!(
            description_call(
                &mut env,
                dummy_for(b"gen:unknown"),
                dummy_for(b"w:unknown"),
                self_value
            ),
            ""
        );
    }

    #[test]
    fn the_description_dispatch_thunk_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(
            env.dyld
                .lookup("_$ss23CustomStringConvertibleP11descriptionSSvgTj")
                .is_some(),
            "the Bilibili crash symbol must resolve to HLE, not the auto-stub"
        );
    }

    // ---- Foundation struct metadata accessors ------------------------------

    #[test]
    fn value_witness_copy_follows_the_metadata_layout() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let vwt = guest_malloc(SWIFT_VWT_LEN).to_bits();
        unsafe { crate::guest_write_u64(vwt + SWIFT_VWT_SIZE_OFFSET, 8) };
        let record = guest_malloc(32).to_bits();
        unsafe {
            crate::guest_write_u64(record, vwt);
            crate::guest_write_u64(record + 8, SWIFT_METADATA_KIND_STRUCT);
        }
        let metadata = record + 8;
        let src = guest_malloc(8).to_bits();
        let dst = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(src, 0x1122_3344_5566_7788) };
        swift_vwt_copy_impl(dst, src, metadata);
        assert_eq!(unsafe { crate::guest_read_u64(dst) }, 0x1122_3344_5566_7788);
        let mut regs = Regs::new();
        regs.x[0] = dst;
        regs.x[1] = src;
        regs.x[2] = metadata;
        s_swift_vwt_init_copy(&mut env, &mut regs);
        assert_eq!(regs.x[0], dst, "the copy witness returns the destination");
    }

    #[test]
    fn string_encoding_metadata_accessor_returns_complete_metadata() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        env.set_hle_state(crate::State::new());
        // The value witnesses are host trampolines; building them needs the
        // trampoline pool, which only exists once guest memory is mapped.
        // Skip where this test process cannot map a pool.
        if env.ensure_host_pool(0x2000_0000).is_err() {
            return;
        }
        let mut regs = Regs::new();
        regs.x[0] = 0; // MetadataRequest: blocking complete
        s_swift_string_encoding_metadata(&mut env, &mut regs);
        let metadata = regs.x[0];
        assert_ne!(metadata, 0);
        assert_eq!(regs.x[1], 0, "MetadataState::Complete");
        assert_eq!(
            unsafe { crate::guest_read_u64(metadata) },
            SWIFT_METADATA_KIND_STRUCT
        );
        let vwt = unsafe { crate::guest_read_u64(metadata - 8) };
        assert_ne!(vwt, 0);
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET) },
            8
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET + 8) },
            8
        );
        assert_eq!(
            unsafe { crate::guest_read_u32(vwt + SWIFT_VWT_SIZE_OFFSET + 16) },
            7
        );
        // Identity is stable across calls.
        let mut again = Regs::new();
        s_swift_string_encoding_metadata(&mut env, &mut again);
        assert_eq!(again.x[0], metadata);
        // The initializeWithCopy witness slot is a callable HLE trampoline.
        let init_copy = unsafe { crate::guest_read_u64(vwt + 0x10) };
        let src = guest_malloc(8).to_bits();
        let dst = guest_malloc(8).to_bits();
        unsafe { crate::guest_write_u64(src, 0x0102_0304_0506_0708) };
        let mut call = Regs::new();
        call.x[0] = dst;
        call.x[1] = src;
        call.x[2] = metadata;
        if i2d64_core::abi::call_guest_function(&mut env, init_copy, &mut call, &[], 0).is_ok() {
            assert_eq!(unsafe { crate::guest_read_u64(dst) }, 0x0102_0304_0506_0708);
            assert_eq!(call.x[0], dst);
        }
    }

    #[test]
    fn the_string_encoding_metadata_accessor_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(env.dyld.lookup("_$sSS10FoundationE8EncodingVMa").is_some());
    }

    // ---- Object headers and deallocation -----------------------------------

    #[test]
    fn stack_and_static_objects_get_the_standard_header() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let metadata = dummy_for(b"stack-object-metadata");

        let stack = guest_malloc(64).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = metadata;
        regs.x[1] = stack;
        s_swift_init_stack_object(&mut env, &mut regs);
        assert_eq!(regs.x[0], stack);
        assert_eq!(unsafe { crate::guest_read_u64(stack) }, metadata);
        assert_eq!(
            unsafe { crate::guest_read_u64(stack + 8) },
            SWIFT_STACK_OBJECT_REFCOUNT
        );
        assert_eq!(
            SWIFT_STACK_OBJECT_REFCOUNT, 5,
            "initForNotFreeing writes RefCountBits(0, 2) with PureSwiftDealloc"
        );

        let fixed = guest_malloc(64).to_bits();
        let mut regs = Regs::new();
        regs.x[0] = metadata;
        regs.x[1] = fixed;
        s_swift_init_static_object(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(fixed) }, metadata);
        assert_eq!(
            unsafe { crate::guest_read_u64(fixed + 8) },
            SWIFT_IMMORTAL_REFCOUNT
        );
    }

    #[test]
    fn set_deallocating_moves_the_last_strong_reference_to_deiniting() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let object = guest_malloc(64).to_bits();
        // RefCountBits(strongExtra: 3, unowned: 1): four strong references.
        let bits = (3u64 << 33) | SWIFT_RC_PURE_SWIFT_DEALLOC | (1 << 1);
        unsafe { crate::guest_write_u64(object + 8, bits) };
        let mut regs = Regs::new();
        regs.x[0] = object;
        s_swift_set_deallocating(&mut env, &mut regs);
        assert_eq!(
            unsafe { crate::guest_read_u64(object + 8) },
            SWIFT_RC_IS_DEINITING | SWIFT_RC_PURE_SWIFT_DEALLOC | (1 << 1),
            "strong-extra count cleared, IsDeiniting set, unowned/flags kept"
        );
    }

    #[test]
    fn set_deallocating_leaves_immortal_objects_alone() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let object = guest_malloc(64).to_bits();
        unsafe { crate::guest_write_u64(object + 8, SWIFT_IMMORTAL_REFCOUNT) };
        let mut regs = Regs::new();
        regs.x[0] = object;
        s_swift_set_deallocating(&mut env, &mut regs);
        assert_eq!(
            unsafe { crate::guest_read_u64(object + 8) },
            SWIFT_IMMORTAL_REFCOUNT
        );
    }

    #[test]
    fn the_set_deallocating_symbol_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(env.dyld.lookup("_swift_setDeallocating").is_some());
    }

    // ---- Array destruction --------------------------------------------------

    #[test]
    fn array_destroy_skips_unmaterialized_element_metadata() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let elements = guest_malloc(32).to_bits();
        unsafe { crate::guest_write_u64(elements, 0x1122_3344_5566_7788) };
        // `Any`'s metadata is a missing-symbol trampoline in an HLE session;
        // the handler must skip destruction rather than read through it.
        let mut regs = Regs::new();
        regs.x[0] = elements;
        regs.x[1] = 1;
        regs.x[2] = dummy_for(b"yp");
        s_swift_array_destroy(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
        assert_eq!(
            unsafe { crate::guest_read_u64(elements) },
            0x1122_3344_5566_7788,
            "skipping destruction leaves the element bytes alone"
        );
        // Zero count is a no-op even with a null metadata pointer.
        let mut regs = Regs::new();
        regs.x[1] = 0;
        s_swift_array_destroy(&mut env, &mut regs);
        assert_eq!(regs.x[0], 0);
    }

    #[test]
    fn value_witness_flags_use_inverted_pod_polarity() {
        assert!(swift_vwt_is_pod(0));
        assert!(swift_vwt_is_pod(0x7), "alignment mask only");
        assert!(!swift_vwt_is_pod(SWIFT_VWT_IS_NON_POD));
    }

    #[test]
    fn the_array_destroy_symbol_is_registered() {
        let mut env = Environment::new(Settings::default());
        crate::register_all(&mut env);
        assert!(env.dyld.lookup("_swift_arrayDestroy").is_some());
    }

    #[test]
    fn swift_metadata_accessor_family_synthesizes_complete_metadata() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        crate::register_all(&mut env);

        let handler =
            family_resolve("_$s10Foundation4UUIDVMa").expect("UUID metadata accessor family");
        let idx = env.dyld.register("_$s10Foundation4UUIDVMa", handler);
        let mut regs = Regs::new();
        env.current_dispatch_index = idx;
        handler(&mut env, &mut regs);
        env.current_dispatch_index = 0;
        assert_eq!(regs.x[1], 0, "metadata is complete");
        let metadata = regs.x[0];
        assert_ne!(metadata, 0);
        let vwt = unsafe { crate::guest_read_u64(metadata - 8) };
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET) },
            16,
            "UUID value size"
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(metadata) },
            SWIFT_METADATA_KIND_STRUCT
        );

        // Enum accessors get the enum metadata kind.
        let handler = family_resolve("_$s8Dispatch0A3QoSV0B6SClassOMa")
            .expect("enum metadata accessor family");
        let idx = env.dyld.register("_$s8Dispatch0A3QoSV0B6SClassOMa", handler);
        let mut regs = Regs::new();
        env.current_dispatch_index = idx;
        handler(&mut env, &mut regs);
        env.current_dispatch_index = 0;
        assert_eq!(regs.x[1], 0);
        assert_eq!(
            unsafe { crate::guest_read_u64(regs.x[0]) },
            SWIFT_METADATA_KIND_ENUM
        );

        // Class metadata accessors stay with the normal missing-symbol path.
        assert!(family_resolve("_$s10Foundation11JSONDecoderCMa").is_none());
    }

    #[test]
    fn swift_uuid_init_and_uuid_string() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let out = i2d64_core::memory::guest_malloc(16).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = out;
        s_swift_uuid_init(&mut env, &mut regs);
        let bytes = unsafe { crate::guest_read(out, 16) };

        let mut regs = Regs::new();
        regs.x[20] = out;
        s_swift_uuid_uuid_string(&mut env, &mut regs);
        let text = String::from_utf8(
            swift_string_contents(&mut env, regs.x[0], regs.x[1]).expect("readable uuid string"),
        )
        .unwrap();
        let expected = format!(
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        );
        assert_eq!(text, expected);
        assert_eq!(text.len(), 36);

        let other = i2d64_core::memory::guest_malloc(16).to_bits();
        unsafe { crate::guest_write(other, &bytes) };
        let mut regs = Regs::new();
        regs.x[0] = out;
        regs.x[1] = other;
        s_swift_uuid_equal(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1);
    }

    #[test]
    fn swift_dispatch_overlay_values_have_expected_layout() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());
        let out = i2d64_core::memory::guest_malloc(16).to_bits();

        let mut regs = Regs::new();
        regs.x[8] = out;
        s_swift_dispatch_qos_unspecified(&mut env, &mut regs);
        let qos = unsafe { crate::guest_read(out, 16) };
        assert_eq!(qos[0], 5, "unspecified tag");
        assert_eq!(&qos[8..16], &[0u8; 8], "relativePriority");

        let mut regs = Regs::new();
        regs.x[20] = out;
        s_swift_dispatch_qos_class(&mut env, &mut regs);
        assert_eq!(regs.x[0], 5);

        let mut regs = Regs::new();
        regs.x[8] = out;
        s_swift_dispatch_attributes_concurrent(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, 2);

        let mut regs = Regs::new();
        regs.x[8] = out;
        s_swift_dispatch_time_distant_future(&mut env, &mut regs);
        assert_eq!(unsafe { crate::guest_read_u64(out) }, u64::MAX);
        let mut regs = Regs::new();
        regs.x[8] = out;
        s_swift_dispatch_time_now(&mut env, &mut regs);
        assert_ne!(unsafe { crate::guest_read_u64(out) }, 0);

        let mut regs = Regs::new();
        s_swift_dispatch_qosclass_default(&mut env, &mut regs);
        assert_eq!(regs.x[0], 2);
    }

    #[test]
    fn swift_string_hash_and_format_handle_integer_conversion() {
        let mut env = Environment::new(Settings::default());
        env.set_hle_state(crate::State::new());

        let text = swift_string_words(b"abc").unwrap();
        let mut regs = Regs::new();
        regs.x[0] = text[0];
        regs.x[1] = text[1];
        s_swift_string_hash_value(&mut env, &mut regs);
        let hash = regs.x[0];

        let format = swift_string_words(b"%lx").unwrap();
        let args = i2d64_core::memory::guest_malloc(0x30).to_bits();
        unsafe {
            crate::guest_write_u64(args + 0x10, 1);
            crate::guest_write_u64(args + 0x18, 2);
            crate::guest_write_u64(args + 0x20, 0x1a2b);
        }
        let mut regs = Regs::new();
        regs.x[0] = format[0];
        regs.x[1] = format[1];
        regs.x[2] = args;
        s_swift_string_format(&mut env, &mut regs);
        let text = String::from_utf8(
            swift_string_contents(&mut env, regs.x[0], regs.x[1])
                .expect("readable formatted string"),
        )
        .unwrap();
        assert_eq!(text, "1a2b");

        // A plain conversion plus a literal percent.
        let format = swift_string_words(b"v=%d%%").unwrap();
        let mut regs = Regs::new();
        regs.x[0] = format[0];
        regs.x[1] = format[1];
        regs.x[2] = args;
        s_swift_string_format(&mut env, &mut regs);
        let text = String::from_utf8(
            swift_string_contents(&mut env, regs.x[0], regs.x[1])
                .expect("readable formatted string"),
        )
        .unwrap();
        assert_eq!(text, "v=6699%");
        assert_ne!(hash, 0);
    }

    #[test]
    fn string_hash_into_matches_the_dictionary_bridge_hashing() {
        let mut env = Environment::new(Settings::default());
        let hasher = i2d64_core::memory::guest_malloc(HASHER_SIZE).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = hasher;
        regs.x[0] = 0; // dictionary seed
        s_hasher_init_seed(&mut env, &mut regs);
        let words = swift_string_words(b"HOME").unwrap();
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        regs.x[1] = words[0];
        regs.x[2] = words[1];
        s_swift_string_hash_into(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[0] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        let guest_hash = regs.x[0];
        assert_eq!(
            guest_hash,
            swift_string_hash_with_seed(&mut env, b"HOME", 0),
            "the guest's out-of-line hashing and the bridge's bucket hash must agree"
        );
    }

    #[test]
    fn dictionary_bridge_builds_a_lookup_table_the_guest_can_probe() {
        let mut env = Environment::new(Settings::default());
        let dict = crate::state(&mut env)
            .objc
            .alloc_object("NSMutableDictionary");
        for (key, value) in [("HOME", "/home/mobile"), ("PATH", "/usr/bin:/bin")] {
            let key_ptr = crate::state(&mut env).objc.alloc_nsstring(key);
            let value_ptr = crate::state(&mut env).objc.alloc_nsstring(value);
            if let Some(o) = crate::state(&mut env).objc.objects.get_mut(&dict) {
                o.dict_val.insert(key.to_string(), value_ptr);
                o.dict_key_obj.insert(key.to_string(), key_ptr);
            }
        }
        let string_meta = dummy_for(b"SS");
        let mut regs = Regs::new();
        regs.x[0] = dict;
        regs.x[1] = string_meta;
        regs.x[2] = string_meta;
        s_swift_dictionary_bridge_from_nsdictionary(&mut env, &mut regs);
        let storage = regs.x[0];
        assert_ne!(storage, 0, "bridge must return a dictionary storage pointer");
        assert_eq!(
            unsafe { crate::guest_read_u64(storage + 0x10) },
            2,
            "count at +0x10"
        );

        // Probe the table the way the guest's inlined lookup does: hash the
        // key with the stored seed, mask by the scale, walk the bitmap, and
        // compare the key slot.
        let scale = unsafe { crate::guest_read_u64(storage + 0x20) } & 0xff;
        let mask = (1u64 << scale) - 1;
        let hash = swift_string_hash_with_seed(&mut env, b"HOME", 0);
        let mut bucket = hash & mask;
        let keys = unsafe { crate::guest_read_u64(storage + 0x30) };
        let values = unsafe { crate::guest_read_u64(storage + 0x38) };
        loop {
            let word = unsafe { crate::guest_read_u64(storage + 0x40 + (bucket / 64) * 8) };
            assert_ne!(
                (word >> (bucket % 64)) & 1,
                0,
                "HOME's bucket must be occupied"
            );
            let key_words = unsafe {
                (
                    crate::guest_read_u64(keys + bucket * 16),
                    crate::guest_read_u64(keys + bucket * 16 + 8),
                )
            };
            let text = String::from_utf8(
                swift_string_contents(&mut env, key_words.0, key_words.1)
                    .expect("readable key"),
            )
            .unwrap();
            if text == "HOME" {
                let value_words = unsafe {
                    (
                        crate::guest_read_u64(values + bucket * 16),
                        crate::guest_read_u64(values + bucket * 16 + 8),
                    )
                };
                let value = String::from_utf8(
                    swift_string_contents(&mut env, value_words.0, value_words.1)
                        .expect("readable value"),
                )
                .unwrap();
                assert_eq!(value, "/home/mobile");
                break;
            }
            bucket = (bucket + 1) & mask;
        }

        // nil source and non-String type pairs yield an empty dictionary.
        let mut regs = Regs::new();
        regs.x[0] = 0;
        regs.x[1] = string_meta;
        regs.x[2] = string_meta;
        s_swift_dictionary_bridge_from_nsdictionary(&mut env, &mut regs);
        assert_eq!(
            unsafe { crate::guest_read_u64(regs.x[0] + 0x10) },
            0,
            "nil source is an empty dictionary"
        );
    }

    #[test]
    fn string_compare_with_smol_check_matches_content() {
        let mut env = Environment::new(Settings::default());
        let a = swift_string_words(b"abc").unwrap();
        let b = swift_string_words(b"abd").unwrap();
        let mut regs = Regs::new();
        regs.x[0] = a[0];
        regs.x[1] = a[1];
        regs.x[2] = a[0];
        regs.x[3] = a[1];
        regs.x[4] = 0;
        s_swift_string_compare_with_smol_check(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1, "equal strings match expecting .equal");
        let mut regs = Regs::new();
        regs.x[0] = a[0];
        regs.x[1] = a[1];
        regs.x[2] = b[0];
        regs.x[3] = b[1];
        regs.x[4] = 0;
        s_swift_string_compare_with_smol_check(&mut env, &mut regs);
        assert_eq!(
            regs.x[0], 0,
            "different strings do not match expecting .equal"
        );
        let mut regs = Regs::new();
        regs.x[0] = a[0];
        regs.x[1] = a[1];
        regs.x[2] = b[0];
        regs.x[3] = b[1];
        regs.x[4] = 1; // .less
        s_swift_string_compare_with_smol_check(&mut env, &mut regs);
        assert_eq!(regs.x[0], 1, "abc < abd");
    }

    #[test]
    fn hasher_combine_and_finalize_accept_the_swiftself_register() {
        // Reference result: seeded hasher, one combined 1, finalize.
        let expected = {
            let mut env = Environment::new(Settings::default());
            crate::state(&mut env).swift.execution_seed = (3, 4);
            let hasher = guest_malloc(HASHER_SIZE).to_bits();
            let mut regs = Regs::new();
            regs.x[8] = hasher;
            regs.x[0] = 0x0f0f;
            s_hasher_init_seed(&mut env, &mut regs);
            let mut regs = Regs::new();
            regs.x[0] = hasher;
            regs.x[1] = 1;
            s_hasher_combine(&mut env, &mut regs);
            let mut regs = Regs::new();
            regs.x[0] = hasher;
            s_hasher_finalize(&mut env, &mut regs);
            regs.x[0]
        };
        // Same sequence, but with the real guest convention: hasher in x20,
        // argument in x0.
        let mut env = Environment::new(Settings::default());
        crate::state(&mut env).swift.execution_seed = (3, 4);
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = hasher;
        regs.x[0] = 0x0f0f;
        s_hasher_init_seed(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[20] = hasher;
        regs.x[0] = 1;
        s_hasher_combine(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[20] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        assert_eq!(regs.x[0], expected);
    }

    #[test]
    fn dictionary_storage_allocate_capacity_two_is_empty_and_probeable() {
        let mut env = Environment::new(Settings::default());
        let meta = dummy_for(b"storage-meta");
        let mut regs = Regs::new();
        regs.x[0] = 2; // capacity
        regs.x[20] = meta; // Self metatype
        s_swift_dictionary_storage_allocate(&mut env, &mut regs);
        let storage = regs.x[0];
        assert_ne!(storage, 0);
        assert_eq!(unsafe { crate::guest_read_u64(storage) }, meta);
        assert_eq!(unsafe { crate::guest_read_u64(storage + 0x10) }, 0);
        let scale = unsafe { crate::guest_read_u64(storage + 0x20) } & 0xff;
        assert!(scale >= 2, "two entries need at least four buckets");
        let bucket_count = 1u64 << scale;
        assert_eq!(
            unsafe { crate::guest_read_u64(storage + 0x18) },
            bucket_count * 3 / 4,
            "capacity field is 3/4 of the bucket count"
        );
        assert_eq!(unsafe { crate::guest_read_u64(storage + 0x28) }, 0, "seed");
        assert_ne!(unsafe { crate::guest_read_u64(storage + 0x30) }, 0, "keys");
        assert_ne!(
            unsafe { crate::guest_read_u64(storage + 0x38) },
            0,
            "values"
        );
        for word in 0..bucket_count.div_ceil(64) {
            assert_eq!(
                unsafe { crate::guest_read_u64(storage + 0x40 + word * 8) },
                0,
                "bitmap starts empty"
            );
        }

        // One guest-style byte-key insert, then a probe with the same hash:
        // Hasher.init(seed: storage.seed) + combine(key) + finalize using the
        // x20 self register.
        let hasher = guest_malloc(HASHER_SIZE).to_bits();
        let mut regs = Regs::new();
        regs.x[8] = hasher;
        regs.x[0] = 0;
        s_hasher_init_seed(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[20] = hasher;
        regs.x[0] = 0x2a;
        s_hasher_combine(&mut env, &mut regs);
        let mut regs = Regs::new();
        regs.x[20] = hasher;
        s_hasher_finalize(&mut env, &mut regs);
        let hash = regs.x[0];
        let mask = bucket_count - 1;
        let bucket = hash & mask;
        let keys = unsafe { crate::guest_read_u64(storage + 0x30) };
        let values = unsafe { crate::guest_read_u64(storage + 0x38) };
        unsafe {
            crate::guest_write(keys + bucket, &[0x2a]);
            crate::guest_write_u64(values + bucket * 8, 0xdead_beef);
            let word_ptr = storage + 0x40 + (bucket / 64) * 8;
            let old = crate::guest_read_u64(word_ptr);
            crate::guest_write_u64(word_ptr, old | (1 << (bucket % 64)));
        }
        // Probe the bucket the way the guest's inlined find does.
        let bit = unsafe {
            (crate::guest_read_u64(storage + 0x40 + (bucket / 64) * 8) >> (bucket % 64)) & 1
        };
        assert_eq!(bit, 1, "bitmap bit follows the insert");
        assert_eq!(unsafe { crate::guest_read_u64(keys + bucket) } & 0xff, 0x2a);
        assert_eq!(
            unsafe { crate::guest_read_u64(values + bucket * 8) },
            0xdead_beef
        );
    }

    #[test]
    fn empty_collection_singletons_are_real_zero_count_objects() {
        let mut env = Environment::new(Settings::default());
        let array = resolve_empty_singleton(&mut env, "_swiftEmptyArrayStorage")
            .expect("empty array storage");
        assert_eq!(
            unsafe { crate::guest_read_u64(array + 0x10) },
            0,
            "empty array count"
        );
        let dict = resolve_empty_singleton(&mut env, "_swiftEmptyDictionarySingleton")
            .expect("empty dictionary singleton");
        assert_eq!(
            unsafe { crate::guest_read_u64(dict + 0x10) },
            0,
            "empty dictionary count"
        );
        let set = resolve_empty_singleton(&mut env, "_swiftEmptySetSingleton")
            .expect("empty set singleton");
        assert_eq!(
            unsafe { crate::guest_read_u64(set + 0x10) },
            0,
            "empty set count"
        );
        // Cached per HLE state.
        assert_eq!(
            resolve_empty_singleton(&mut env, "_swiftEmptyArrayStorage"),
            Some(array)
        );
        // Unknown names are left to the normal resolution path.
        assert!(resolve_empty_singleton(&mut env, "somethingElse").is_none());
        // The dynamic-variable hook returns the object for the data symbol.
        assert_eq!(
            crate::objc::resolve_dynamic_hle_variable(&mut env, "__swiftEmptyArrayStorage"),
            Some(array)
        );
    }

    #[test]
    fn dictionary_storage_resize_returns_an_empty_wider_storage() {
        let mut env = Environment::new(Settings::default());
        let meta = dummy_for(b"storage-meta");
        let mut regs = Regs::new();
        regs.x[0] = 2;
        regs.x[20] = meta;
        s_swift_dictionary_storage_allocate(&mut env, &mut regs);
        let original = regs.x[0];
        assert_ne!(original, 0);
        // Give the original a recognizable seed; resize must carry it over.
        unsafe { crate::guest_write_u64(original + 0x28, 0x1234_5678) };
        let original_scale = unsafe { crate::guest_read_u64(original + 0x20) } & 0xff;

        let mut regs = Regs::new();
        regs.x[0] = original;
        regs.x[1] = 8; // capacity
        regs.x[2] = 1; // move
        regs.x[20] = meta;
        s_swift_dictionary_storage_resize(&mut env, &mut regs);
        let resized = regs.x[0];
        assert_ne!(resized, 0);
        assert_ne!(resized, original);
        assert_eq!(unsafe { crate::guest_read_u64(resized) }, meta);
        assert_eq!(
            unsafe { crate::guest_read_u64(resized + 0x10) },
            0,
            "the guest re-inserts the old entries itself"
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(resized + 0x28) },
            0x1234_5678,
            "seed preserved"
        );
        let scale = unsafe { crate::guest_read_u64(resized + 0x20) } & 0xff;
        assert!(scale > original_scale, "8 entries need a wider table");
        let bucket_count = 1u64 << scale;
        assert_eq!(
            unsafe { crate::guest_read_u64(resized + 0x18) },
            bucket_count * 3 / 4
        );
        for word in 0..bucket_count.div_ceil(64) {
            assert_eq!(
                unsafe { crate::guest_read_u64(resized + 0x40 + word * 8) },
                0,
                "new bitmap starts empty"
            );
        }
        // The original storage is untouched.
        assert_eq!(
            unsafe { crate::guest_read_u64(original + 0x28) },
            0x1234_5678,
            "resize is non-destructive; the guest clears/moves the old table"
        );
    }

    #[test]
    fn string_bridge_from_nsstring_keeps_the_text() {
        let mut env = Environment::new(Settings::default());
        let ns = crate::state(&mut env).objc.alloc_nsstring("hello 世界");
        let mut regs = Regs::new();
        regs.x[0] = ns;
        s_swift_string_bridge_from_objectivec(&mut env, &mut regs);
        assert_eq!(
            swift_string_contents(&mut env, regs.x[0], regs.x[1]).unwrap(),
            "hello 世界".as_bytes()
        );
        // A nil NSString? bridges to the empty string.
        let mut regs = Regs::new();
        s_swift_string_bridge_from_objectivec(&mut env, &mut regs);
        assert_eq!(
            swift_string_contents(&mut env, regs.x[0], regs.x[1]).unwrap(),
            b""
        );
    }

    #[test]
    fn dictionary_storage_copy_is_empty_with_the_original_capacity_and_seed() {
        let mut env = Environment::new(Settings::default());
        let meta = dummy_for(b"storage-meta");
        let mut regs = Regs::new();
        regs.x[0] = 4;
        regs.x[20] = meta;
        s_swift_dictionary_storage_allocate(&mut env, &mut regs);
        let original = regs.x[0];
        assert_ne!(original, 0);
        unsafe {
            crate::guest_write_u64(original + 0x10, 2); // count
            crate::guest_write_u64(original + 0x28, 0xabcd); // seed
        }
        let mut regs = Regs::new();
        regs.x[0] = original;
        regs.x[20] = meta;
        s_swift_dictionary_storage_copy(&mut env, &mut regs);
        let copy = regs.x[0];
        assert_ne!(copy, 0);
        assert_ne!(copy, original);
        assert_eq!(unsafe { crate::guest_read_u64(copy) }, meta);
        assert_eq!(
            unsafe { crate::guest_read_u64(copy + 0x10) },
            0,
            "the guest re-inserts the entries itself"
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(copy + 0x28) },
            0xabcd,
            "seed preserved"
        );
        let scale = unsafe { crate::guest_read_u64(copy + 0x20) } & 0xff;
        let bucket_count = 1u64 << scale;
        assert!(
            bucket_count >= 8,
            "must fit the original capacity of 6 entries"
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(copy + 0x18) },
            bucket_count * 3 / 4
        );
        for word in 0..bucket_count.div_ceil(64) {
            assert_eq!(
                unsafe { crate::guest_read_u64(copy + 0x40 + word * 8) },
                0,
                "new bitmap starts empty"
            );
        }
        assert_eq!(
            unsafe { crate::guest_read_u64(original + 0x10) },
            2,
            "the original storage is untouched"
        );
    }

    #[test]
    fn optional_metadata_accessor_appends_a_tag_to_plain_values() {
        let mut env = Environment::new(Settings::default());
        env.ensure_host_pool(0x6000_0000).expect("host pool");
        crate::register_all(&mut env);
        let wrapped =
            synthetic_value_metadata(&mut env, "test-wrapped", 16, 8, SWIFT_METADATA_KIND_STRUCT)
                .expect("wrapped metadata");
        let handler = family_resolve("_$sSqMa").expect("Optional metadata accessor");
        let idx = env.dyld.register("_$sSqMa", handler);
        let mut regs = Regs::new();
        regs.x[0] = 0; // MetadataRequest::complete
        regs.x[1] = wrapped;
        env.current_dispatch_index = idx;
        handler(&mut env, &mut regs);
        env.current_dispatch_index = 0;
        assert_eq!(regs.x[1], 0, "metadata is complete");
        let metadata = regs.x[0];
        assert_ne!(metadata, 0);
        assert_eq!(
            unsafe { crate::guest_read_u64(metadata) },
            SWIFT_METADATA_KIND_ENUM
        );
        let vwt = unsafe { crate::guest_read_u64(metadata - 8) };
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET) },
            17,
            "16-byte payload plus one tag byte"
        );
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET + 8) },
            24,
            "tagged value stride"
        );

        // Unknown wrapped metadata falls back to a one-word optional.
        let mut regs = Regs::new();
        env.current_dispatch_index = idx;
        handler(&mut env, &mut regs);
        env.current_dispatch_index = 0;
        let metadata = regs.x[0];
        assert_ne!(metadata, 0);
        let vwt = unsafe { crate::guest_read_u64(metadata - 8) };
        assert_eq!(
            unsafe { crate::guest_read_u64(vwt + SWIFT_VWT_SIZE_OFFSET) },
            8,
            "fallback optional is one word"
        );
    }
}
