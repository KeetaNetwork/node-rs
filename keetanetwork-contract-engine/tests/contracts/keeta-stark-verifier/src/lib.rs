//! The shielded pool's proof verifier as a contract (SPEC g): instruction
//! data is the 64 public values (`u32` LE, each below p), then a
//! `keeta-spend-v1` proof (`postcard`). It returns nothing, keeps no state
//! and has no effects; any failure fails the call with the verifier's error.

#![allow(unsafe_code)]

#[cfg(target_os = "solana")]
use keetanetwork_contract_std::{bail, Context, ContractResult};

#[cfg(target_os = "solana")]
fn process(ctx: &mut Context) -> ContractResult {
	if let Err(error) = keetanetwork_shielded_verifier::check(ctx.data) {
		bail!(error.message());
	}
	Ok(())
}

/// A freeing allocator inside the engine's 256 KiB heap: the SDK's bump
/// allocator never frees, and verification allocates more than the heap
/// holds over its run. Segregated free lists, one size class per 16 B up to
/// 512 B (most blocks, found without a leading-zero count, which sBPF lacks)
/// and four per power of two above, to 256 KiB; a bump pointer for fresh
/// blocks; freeing or growing the topmost block moves the bump pointer. Its
/// state lives in the heap's first words (contracts have no writable statics).
#[cfg(target_os = "solana")]
mod heap {
	use core::alloc::{GlobalAlloc, Layout};

	const START: usize = keetanetwork_contract_std::abi::HEAP_START as usize;
	const END: usize = START + keetanetwork_contract_std::abi::HEAP_SIZE;
	/// Classes of 16 B steps, up to this size.
	const SMALL: usize = 512;
	const CLASSES: usize = SMALL / 16 + 4 * 9;
	/// Word 0: the bump pointer; words 1 and on: the free lists' heads.
	const HEADER: usize = 8 * (1 + CLASSES);

	fn word(i: usize) -> *mut usize {
		(START + 8 * i) as *mut usize
	}

	/// The class and the block size for `size` bytes (at most `isize::MAX`, as
	/// any `Layout` is): above `SMALL`, `size` lies in `(2^log, 2^(log+1)]`
	/// and rounds up to a quarter step of `2^log`, five to eight of them.
	#[inline(always)]
	fn class(size: usize) -> (usize, usize) {
		if size <= SMALL {
			let rounded = (size.max(1) + 15) & !15;
			(rounded / 16 - 1, rounded)
		} else {
			let log = (usize::BITS - 1 - (size - 1).leading_zeros()) as usize;
			let step = 1usize << (log - 2);
			let rounded = (size + step - 1) & !(step - 1);
			(SMALL / 16 + (log - 9) * 4 + (rounded / step - 5), rounded)
		}
	}

	unsafe fn bump(size: usize, align: usize) -> *mut u8 {
		unsafe {
			let current = match *word(0) {
				0 => START + HEADER,
				top => top,
			};
			let start = (current + align - 1) & !(align - 1);
			if start + size > END {
				return core::ptr::null_mut();
			}
			*word(0) = start + size;
			start as *mut u8
		}
	}

	pub struct FreeLists;

	unsafe impl GlobalAlloc for FreeLists {
		unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
			let (class, size) = class(layout.size());
			if class >= CLASSES {
				return core::ptr::null_mut();
			}
			let align = layout.align().max(16);
			unsafe {
				let head = word(1 + class);
				let free = *head;
				if free != 0 && free & (align - 1) == 0 {
					*head = *(free as *const usize);
					return free as *mut u8;
				}
				bump(size, align)
			}
		}

		unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
			let (class, size) = class(layout.size());
			unsafe {
				if pointer as usize + size == *word(0) {
					*word(0) = pointer as usize;
					return;
				}
				let head = word(1 + class);
				*(pointer as *mut usize) = *head;
				*head = pointer as usize;
			}
		}

		unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
			let (_, old) = class(layout.size());
			let (new_class, new) = class(new_size);
			if new_class >= CLASSES {
				return core::ptr::null_mut();
			}
			if new == old {
				return pointer;
			}
			unsafe {
				if pointer as usize + old == *word(0) && pointer as usize + new <= END {
					*word(0) = pointer as usize + new;
					return pointer;
				}
				let moved = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
				if !moved.is_null() {
					core::ptr::copy_nonoverlapping(pointer, moved, layout.size().min(new_size));
					self.dealloc(pointer, layout);
				}
				moved
			}
		}
	}
}

#[cfg(target_os = "solana")]
#[global_allocator]
static ALLOCATOR: heap::FreeLists = heap::FreeLists;

#[cfg(target_os = "solana")]
#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
	unsafe { keetanetwork_contract_std::run(input, process) }
}

#[cfg(target_os = "solana")]
#[no_mangle]
fn custom_panic(info: &core::panic::PanicInfo<'_>) {
	keetanetwork_contract_std::report_panic(info)
}
