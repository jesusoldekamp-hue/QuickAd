#![no_std]

//! QuickAD v2.0 — `#![no_std]` Rust -> WebAssembly O(1) Binary Fuse 16 Engine
//! Implements Graf & Lemire (ACM JEA 2022) 16-bit Binary Fuse Filter lookup
//! with native 64-bit WASM registers, zero heap allocations, and full suffix walk.

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Magic bytes: "QABF" in little-endian (0x4642_4151)
const MAGIC_QABF: u32 = 0x4642_4151;
const VERSION_V2: u32 = 2;
const HEADER_BYTES: usize = 32;

/// Maximum compiled `.bfuse` image size (3.0 MiB -> supports up to ~1.38M domains)
const MAX_FILTER_BYTES: usize = 3_145_728;
/// Maximum DNS domain scratch buffer (RFC 1035 max domain length is 253 bytes)
const MAX_DOMAIN_BYTES: usize = 512;

#[repr(C, align(8))]
struct AlignedBuffer<const N: usize>([u8; N]);

static mut FILTER_BUF: AlignedBuffer<MAX_FILTER_BYTES> = AlignedBuffer([0u8; MAX_FILTER_BYTES]);
static mut DOMAIN_BUF: [u8; MAX_DOMAIN_BYTES] = [0u8; MAX_DOMAIN_BYTES];

struct FilterState {
    initialized: bool,
    seed: u64,
    segment_length: u32,
    segment_mask: u32,
    segment_shift: u32,
    segment_count: u32,
    array_length: u32,
    domain_count: u32,
}

static mut STATE: FilterState = FilterState {
    initialized: false,
    seed: 0,
    segment_length: 0,
    segment_mask: 0,
    segment_shift: 0,
    segment_count: 0,
    array_length: 0,
    domain_count: 0,
};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

#[inline(always)]
pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline(always)]
pub fn hash_domain_seeded(bytes: &[u8], seed: u64) -> u64 {
    let mut h = FNV_OFFSET_BASIS ^ seed;
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(FNV_PRIME);
        i += 1;
    }
    mix64(h)
}

#[inline(always)]
fn fingerprint16(h: u64) -> u16 {
    ((h ^ (h >> 32)) & 0xffff) as u16
}

#[inline(always)]
fn fuse_locations(
    h: u64,
    segment_count: u32,
    segment_length: u32,
    segment_shift: u32,
    segment_mask: u32,
) -> (usize, usize, usize) {
    let s = (((h as u128) * (segment_count as u128)) >> 64) as u32;
    let hh = mix64(h.wrapping_add(GOLDEN_GAMMA));
    let base = s << segment_shift;
    let h0 = base + ((hh as u32) & segment_mask);
    let h1 = base + segment_length + (((hh >> 21) as u32) & segment_mask);
    let h2 = base + (segment_length << 1) + (((hh >> 42) as u32) & segment_mask);
    (h0 as usize, h1 as usize, h2 as usize)
}

#[inline(always)]
unsafe fn read_u32_le(ptr: *const u8, offset: usize) -> u32 {
    let mut bytes = [0u8; 4];
    core::ptr::copy_nonoverlapping(ptr.add(offset), bytes.as_mut_ptr(), 4);
    u32::from_le_bytes(bytes)
}

#[inline(always)]
unsafe fn read_u64_le(ptr: *const u8, offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    core::ptr::copy_nonoverlapping(ptr.add(offset), bytes.as_mut_ptr(), 8);
    u64::from_le_bytes(bytes)
}

#[inline(always)]
unsafe fn read_fp_u16(table_ptr: *const u8, idx: usize) -> u16 {
    let byte_off = idx << 1;
    let lo = *table_ptr.add(byte_off) as u16;
    let hi = (*table_ptr.add(byte_off + 1) as u16) << 8;
    lo | hi
}

/// Returns pointer to static filter buffer inside WASM linear memory.
#[no_mangle]
pub extern "C" fn get_filter_ptr() -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!(FILTER_BUF.0) as *mut u8 }
}

/// Returns maximum filter capacity in bytes.
#[no_mangle]
pub extern "C" fn get_filter_capacity() -> usize {
    MAX_FILTER_BYTES
}

/// Returns pointer to 512-byte domain scratch buffer inside WASM linear memory.
#[no_mangle]
pub extern "C" fn get_domain_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(DOMAIN_BUF) as *mut u8
}

/// Returns indexed domain count loaded into the WASM filter.
#[no_mangle]
pub extern "C" fn get_domain_count() -> u32 {
    unsafe { (*core::ptr::addr_of!(STATE)).domain_count }
}

/// Returns Binary Fuse 16 slot count loaded into the WASM filter.
#[no_mangle]
pub extern "C" fn get_array_length() -> u32 {
    unsafe { (*core::ptr::addr_of!(STATE)).array_length }
}

/// Validate and initialize the Binary Fuse 16 header already copied into `FILTER_BUF`.
/// Returns number of indexed domains on success, or negative error code on failure.
#[no_mangle]
pub extern "C" fn init_filter(byte_len: usize) -> i32 {
    if byte_len < HEADER_BYTES || byte_len > MAX_FILTER_BYTES {
        return -1;
    }
    unsafe {
        let base = core::ptr::addr_of!(FILTER_BUF.0) as *const u8;
        let magic = read_u32_le(base, 0);
        if magic != MAGIC_QABF {
            return -2;
        }
        let version = read_u32_le(base, 4);
        if version != VERSION_V2 {
            return -3;
        }
        let seed = read_u64_le(base, 8);
        let segment_length = read_u32_le(base, 16);
        let segment_count = read_u32_le(base, 20);
        let array_length = read_u32_le(base, 24);
        let domain_count = read_u32_le(base, 28);

        if segment_length == 0 || (segment_length & (segment_length - 1)) != 0 {
            return -4;
        }
        if segment_count == 0 || array_length != (segment_count + 2) * segment_length {
            return -5;
        }
        let required_bytes = HEADER_BYTES + (array_length as usize) * 2;
        if byte_len < required_bytes {
            return -6;
        }

        STATE = FilterState {
            initialized: true,
            seed,
            segment_length,
            segment_mask: segment_length - 1,
            segment_shift: segment_length.trailing_zeros(),
            segment_count,
            array_length,
            domain_count,
        };

        domain_count as i32
    }
}

/// Exact single-slice O(1) Binary Fuse 16 membership check (3 L1-cached reads, 2 XORs).
#[inline(always)]
unsafe fn contains_slice(slice: &[u8], st: &FilterState, table_ptr: *const u8) -> bool {
    let h = hash_domain_seeded(slice, st.seed);
    let fp = fingerprint16(h);
    let (h0, h1, h2) = fuse_locations(
        h,
        st.segment_count,
        st.segment_length,
        st.segment_shift,
        st.segment_mask,
    );
    let x = read_fp_u16(table_ptr, h0) ^ read_fp_u16(table_ptr, h1) ^ read_fp_u16(table_ptr, h2);
    fp == x
}

/// Check normalized domain + all parent suffixes (up to eTLD+1, excluding bare TLD)
/// stored in `DOMAIN_BUF[0..raw_len]`.
///
/// Returns:
/// - `>= 0`: packed `(matched_start << 16) | matched_end` inside `DOMAIN_BUF` when BLOCKED
/// - `-1`: when CLEAN (not in filter)
/// - `-2`: when uninitialized or invalid
#[no_mangle]
pub extern "C" fn check_domain(raw_len: usize) -> i32 {
    if raw_len == 0 || raw_len > MAX_DOMAIN_BYTES {
        return -1;
    }

    unsafe {
        let st = &*core::ptr::addr_of!(STATE);
        if !st.initialized {
            return -2;
        }

        let buf = &mut *core::ptr::addr_of_mut!(DOMAIN_BUF);

        // 1. Trim leading whitespace and lowercase ASCII in place
        let mut start = 0usize;
        let mut end = raw_len;
        while start < end && (buf[start] == b' ' || buf[start] == b'\t') {
            start += 1;
        }
        while end > start && (buf[end - 1] == b' ' || buf[end - 1] == b'\t' || buf[end - 1] == b'.') {
            end -= 1;
        }
        if end <= start {
            return -1;
        }

        let mut dot_count = 0usize;
        let mut i = start;
        while i < end {
            let c = buf[i];
            if c >= b'A' && c <= b'Z' {
                buf[i] = c + 32;
            } else if c == b'.' {
                dot_count += 1;
            }
            i += 1;
        }

        if dot_count == 0 {
            return -1;
        }

        let table_ptr = (core::ptr::addr_of!(FILTER_BUF.0) as *const u8).add(HEADER_BYTES);

        // 2. Walk domain and parent suffixes, stopping before bare TLD (must retain >= 1 dot)
        let mut cur = start;
        let mut remaining_dots = dot_count;
        while remaining_dots >= 1 {
            let slice = &buf[cur..end];
            if contains_slice(slice, st, table_ptr) {
                return ((cur as i32) << 16) | (end as i32);
            }
            // Advance to next dot
            while cur < end && buf[cur] != b'.' {
                cur += 1;
            }
            cur += 1; // skip '.'
            remaining_dots -= 1;
        }

        -1
    }
}
