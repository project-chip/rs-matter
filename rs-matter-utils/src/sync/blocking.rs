/*
 *
 *    Copyright (c) 2024-2026 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

pub use cell_mutex::*;
pub use mutex::*;

mod cell_mutex {
    /// A blocking mutex for `Copy` data, with the API of [`Mutex`](super::Mutex).
    ///
    /// Without the `send-sync` feature this is a plain `Cell`, with no lock and no reentrancy
    /// check: [`CellMutex::lock`] copies the data out, runs the closure on the copy and copies
    /// it back, so a lock that only reads or writes the data is a plain load or store. With
    /// `send-sync` it is a [`Mutex`](super::Mutex).
    pub struct CellMutex<T>(Inner<T>);

    #[cfg(not(feature = "send-sync"))]
    type Inner<T> = core::cell::Cell<T>;

    #[cfg(feature = "send-sync")]
    type Inner<T> = super::Mutex<T>;

    impl<T> CellMutex<T> {
        /// Creates a new mutex in an unlocked state ready for use.
        #[inline]
        pub const fn new(val: T) -> Self {
            Self(Inner::new(val))
        }
    }

    impl<T: Copy> CellMutex<T> {
        /// Grants temporary, exclusive access to the protected data.
        ///
        /// Without `send-sync`, `f` works on a copy of the data, so a change made by locking the
        /// mutex again from within `f` is lost when `f` returns. With `send-sync`, locking it again
        /// panics or deadlocks, depending on the raw mutex.
        #[cfg(not(feature = "send-sync"))]
        #[inline(always)]
        pub fn lock<U>(&self, f: impl FnOnce(&mut T) -> U) -> U {
            let mut data = self.0.get();
            let result = f(&mut data);
            self.0.set(data);

            result
        }

        /// Grants temporary, exclusive access to the protected data.
        ///
        /// Without `send-sync`, `f` works on a copy of the data, so a change made by locking the
        /// mutex again from within `f` is lost when `f` returns. With `send-sync`, locking it again
        /// panics or deadlocks, depending on the raw mutex.
        #[cfg(feature = "send-sync")]
        #[inline(always)]
        pub fn lock<U>(&self, f: impl FnOnce(&mut T) -> U) -> U {
            self.0.lock(f)
        }
    }

    impl<T: Copy> Clone for CellMutex<T> {
        fn clone(&self) -> Self {
            Self::new(self.lock(|data| *data))
        }
    }

    impl<T: Copy + core::fmt::Debug> core::fmt::Debug for CellMutex<T> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            core::fmt::Debug::fmt(&self.lock(|data| *data), f)
        }
    }

    #[cfg(feature = "defmt")]
    impl<T: Copy + defmt::Format> defmt::Format for CellMutex<T> {
        fn format(&self, f: defmt::Formatter<'_>) {
            self.lock(|data| *data).format(f)
        }
    }
}

mod mutex {
    //! A variation of the `embassy-sync` blocking mutex that allows in-place initialization
    //! of the mutex with `Mutex::init(..) -> impl Init<Self>`.
    //! Check `embassy_sync::blocking_mutex::Mutex` for the original implementation.

    #![allow(clippy::should_implement_trait)]

    use core::cell::UnsafeCell;

    use mutex_traits::{ConstInit, ScopedRawMutex};

    use crate::{
        init::{init, Init, UnsafeCellInit},
        sync::blocking::raw::MatterRawMutex,
    };

    /// Blocking mutex (not async)
    ///
    /// Provides a blocking mutual exclusion primitive backed by a raw mutex that implements
    /// [`ScopedRawMutex`] and [`ConstInit`] from the `mutex-traits` crate.
    ///
    /// Which implementation you select depends on the context in which you're using the mutex, and you can choose which kind
    /// of interior mutability fits your use case.
    ///
    /// Use `embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex` when data can be shared between threads and interrupts.
    ///
    /// Use [`NoopRawMutex`](crate::sync::blocking::raw::NoopRawMutex) when data is only shared between tasks running on the same executor.
    ///
    /// [`Mutex::lock`] hands out `&mut T`, so the data needs no `Cell` or `RefCell` inside the mutex.
    /// Locking the mutex again from within [`Mutex::lock`] panics or deadlocks, depending on the
    /// raw mutex.
    ///
    /// In all cases, the blocking mutex is intended to be short lived and not held across await points.
    /// Use the async [`IfMutex`](crate::sync::IfMutex) if you need a lock that is held across await points.
    pub struct Mutex<T: ?Sized, R = MatterRawMutex> {
        // NOTE: `raw` must be FIRST, so when using ThreadModeMutex the "can't drop in non-thread-mode" gets
        // to run BEFORE dropping `data`.
        raw: R,
        data: UnsafeCell<T>,
    }

    unsafe impl<T: ?Sized + Send, R: ScopedRawMutex + Send> Send for Mutex<T, R> {}
    unsafe impl<T: ?Sized + Send, R: ScopedRawMutex + Sync> Sync for Mutex<T, R> {}

    impl<T, R: ConstInit> Mutex<T, R> {
        /// Creates a new mutex in an unlocked state ready for use.
        #[inline]
        pub const fn new(val: T) -> Self {
            Self {
                raw: R::INIT,
                data: UnsafeCell::new(val),
            }
        }

        /// Creates a mutex in-place initializer in an unlocked state ready for use.
        pub fn init<I: Init<T>>(val: I) -> impl Init<Self> {
            init!(Self {
                raw: R::INIT,
                data <- UnsafeCell::init(val),
            })
        }
    }

    impl<T, R: ScopedRawMutex> Mutex<T, R> {
        /// Locks the raw mutex and grants temporary, exclusive access to the protected data.
        ///
        /// Locking the mutex again from within `f` panics or deadlocks, depending on the raw mutex.
        #[inline(always)]
        pub fn lock<U>(&self, f: impl FnOnce(&mut T) -> U) -> U {
            self.raw.with_lock(|| {
                // Safety: the raw mutex is locked for the duration of `f`, and a `ScopedRawMutex`
                // never runs a nested `with_lock` closure while it is locked, so this is the only
                // reference to the data.
                let inner = unsafe { &mut *self.data.get() };
                f(inner)
            })
        }
    }

    impl<T, R> Mutex<T, R> {
        /// Creates a new mutex based on a pre-existing raw mutex.
        ///
        /// This allows creating a mutex in a constant context on stable Rust.
        #[inline]
        pub const fn const_new(raw_mutex: R, val: T) -> Self {
            Self {
                raw: raw_mutex,
                data: UnsafeCell::new(val),
            }
        }

        /// Consumes this mutex, returning the underlying data.
        #[inline]
        pub fn into_inner(self) -> T {
            self.data.into_inner()
        }

        /// Returns a mutable reference to the underlying data.
        ///
        /// Since this call borrows the `Mutex` mutably, no actual locking needs to
        /// take place---the mutable borrow statically guarantees no locks exist.
        #[inline]
        pub fn get_mut(&mut self) -> &mut T {
            unsafe { &mut *self.data.get() }
        }
    }

    impl<T: Clone, R: ScopedRawMutex + ConstInit> Clone for Mutex<T, R> {
        fn clone(&self) -> Self {
            Self::new(self.lock(|data| data.clone()))
        }
    }

    /// Formats the protected data. This locks the mutex, so it must not be used
    /// from within [`Mutex::lock`].
    impl<T: core::fmt::Debug, R: ScopedRawMutex> core::fmt::Debug for Mutex<T, R> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            self.lock(|data| core::fmt::Debug::fmt(data, f))
        }
    }

    /// Formats the protected data. This locks the mutex, so it must not be used
    /// from within [`Mutex::lock`].
    #[cfg(feature = "defmt")]
    impl<T: defmt::Format, R: ScopedRawMutex> defmt::Format for Mutex<T, R> {
        fn format(&self, f: defmt::Formatter<'_>) {
            self.lock(|data| data.format(f))
        }
    }
}

pub mod raw {
    use core::cell::Cell;

    use mutex_traits::{ConstInit, ScopedRawMutex};

    /// The raw mutex used throughout the `rs-matter` codebase
    #[cfg(not(feature = "send-sync"))]
    pub type MatterRawMutex = NoopRawMutex;

    /// The raw mutex used throughout the `rs-matter` codebase
    #[cfg(all(feature = "send-sync", not(feature = "std")))]
    pub type MatterRawMutex = embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

    /// The raw mutex used throughout the `rs-matter` codebase
    #[cfg(all(feature = "send-sync", feature = "std"))]
    pub type MatterRawMutex = StdRawMutex;

    #[cfg(feature = "std")]
    pub use std::*;

    /// A raw mutex for data that is shared only within one thread, e.g. between the tasks of one
    /// executor. Locking it again from within its lock panics.
    ///
    /// Like `embassy_sync::blocking_mutex::raw::NoopRawMutex`, but the reentrancy check is one
    /// shared function, so each `with_lock` call site is only a call and a store, which saves a few
    /// KB of code.
    #[derive(Debug, Default)]
    pub struct NoopRawMutex {
        // `Cell` makes the type `!Sync`
        locked: Cell<bool>,
    }

    impl NoopRawMutex {
        /// Create a new, unlocked `NoopRawMutex`.
        pub const fn new() -> Self {
            Self {
                locked: Cell::new(false),
            }
        }

        /// Sets the lock flag, or panics if it is set already.
        ///
        /// Not inlined, so that all `with_lock` call sites share one copy of the check.
        #[inline(never)]
        fn acquire(&self) {
            #[cold]
            #[inline(never)]
            fn locked_reentrantly() -> ! {
                panic!("NoopRawMutex locked reentrantly")
            }

            if self.locked.replace(true) {
                locked_reentrantly();
            }
        }
    }

    impl ConstInit for NoopRawMutex {
        #[allow(clippy::declare_interior_mutable_const)]
        const INIT: Self = Self::new();
    }

    // Safety: the type is `!Sync`, so it is never locked from two threads at the same time, and
    // a nested lock does not run its closure.
    unsafe impl ScopedRawMutex for NoopRawMutex {
        fn try_with_lock<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
            if self.locked.replace(true) {
                return None;
            }
            let _unlock = Unlock(&self.locked);
            Some(f())
        }

        fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
            self.acquire();
            let _unlock = Unlock(&self.locked);
            f()
        }

        fn is_locked(&self) -> bool {
            self.locked.get()
        }
    }

    /// Clears the lock flag of a [`NoopRawMutex`] when dropped, also when the closure that
    /// holds the lock panics.
    struct Unlock<'a>(&'a Cell<bool>);

    impl Drop for Unlock<'_> {
        fn drop(&mut self) {
            self.0.set(false);
        }
    }

    #[cfg(feature = "std")]
    mod std {
        use std::sync::TryLockError;

        use mutex_traits::{ConstInit, ScopedRawMutex};

        /// A raw mutex using `std::sync::Mutex`. Locking it again from within its lock deadlocks or panics.
        #[derive(Default)]
        pub struct StdRawMutex(std::sync::Mutex<()>);

        impl StdRawMutex {
            pub const fn new() -> Self {
                Self(std::sync::Mutex::new(()))
            }
        }

        impl ConstInit for StdRawMutex {
            #[allow(clippy::declare_interior_mutable_const)]
            const INIT: Self = Self::new();
        }

        unsafe impl ScopedRawMutex for StdRawMutex {
            #[inline(always)]
            fn try_with_lock<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
                let _guard = match self.0.try_lock() {
                    Ok(guard) => guard,
                    Err(TryLockError::WouldBlock) => return None,
                    Err(TryLockError::Poisoned(_)) => panic!("Mutex lock failed"),
                };

                Some(f())
            }

            #[inline(always)]
            fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
                let _guard = unwrap!(self.0.lock(), "Mutex lock failed");

                f()
            }

            fn is_locked(&self) -> bool {
                matches!(self.0.try_lock(), Err(TryLockError::WouldBlock))
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    extern crate std;

    use core::mem::MaybeUninit;

    use mutex_traits::ScopedRawMutex;

    use crate::init::InitMaybeUninit;
    use crate::storage::Vec;
    use crate::sync::blocking::raw::NoopRawMutex;

    use super::{CellMutex, Mutex};

    #[test]
    fn lock_get_mut_into_inner() {
        let mut m = Mutex::<_, NoopRawMutex>::new(1);

        m.lock(|v| *v += 1);
        assert_eq!(m.lock(|v| *v), 2);

        *m.get_mut() = 5;
        assert_eq!(m.lock(|v| *v), 5);

        assert_eq!(m.into_inner(), 5);

        let m = Mutex::const_new(NoopRawMutex::new(), 7);
        assert_eq!(m.lock(|v| *v), 7);
    }

    #[test]
    fn init_in_place() {
        let mut slot = MaybeUninit::<Mutex<Vec<u8, 4>, NoopRawMutex>>::uninit();
        let m = slot.init_with(Mutex::init(Vec::init()));

        m.get_mut().push(3).unwrap();
        assert_eq!(m.lock(|v| (v.len(), v[0])), (1, 3));

        // SAFETY: `slot` was initialized by `init_with` above
        unsafe { slot.assume_init_drop() };
    }

    #[test]
    fn noop_raw_mutex() {
        let raw = NoopRawMutex::new();

        assert_eq!(
            raw.with_lock(|| {
                assert!(raw.is_locked());
                1
            }),
            1
        );
        assert!(!raw.is_locked());

        // Not run while the mutex is locked
        assert_eq!(raw.with_lock(|| raw.try_with_lock(|| ())), None);
        assert_eq!(raw.try_with_lock(|| 2), Some(2));

        // A panic in the closure unlocks the mutex
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            raw.with_lock(|| panic!("in the closure"))
        }));
        assert!(panicked.is_err());
        assert!(!raw.is_locked());
    }

    #[test]
    #[should_panic(expected = "NoopRawMutex locked reentrantly")]
    fn noop_raw_mutex_reentrant() {
        let raw = NoopRawMutex::new();
        raw.with_lock(|| raw.with_lock(|| ()));
    }

    #[test]
    fn cell_mutex() {
        let m = CellMutex::new(1u32);

        assert_eq!(m.lock(|v| *v), 1);
        assert_eq!(
            m.lock(|v| {
                *v += 1;
                *v * 10
            }),
            20
        );
        assert_eq!(m.lock(|v| *v), 2);

        let c = m.clone();
        m.lock(|v| *v = 5);
        assert_eq!(c.lock(|v| *v), 2);
        assert_eq!(std::format!("{m:?}"), "5");
    }
}
