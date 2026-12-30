# Known limitations

This file is referenced by the structured logs (e.g. the auto-stub
report) so humans and AI agents can tell an honest "not yet" apart
from a bug. Everything listed here returns a real error or logs
clearly — nothing silently fakes success (unless the opt-in
`auto_stub` setting is enabled, in which case every fake is logged).

## HLE coverage

- Only `libSystem`'s libc surface is implemented so far
  (`crates/i2d64-hle/src/libc.rs`). Frameworks (Foundation, UIKit,
  CoreGraphics, ...) land per-milestone; until then their symbols
  route to the unimplemented/auto-stub path.
- Darwin ASL (`asl.h`) is implemented as a client/filter model: `asl_open`,
  `asl_new`, `asl_set_filter`, `asl_get_filter`,
  `asl_set_output_file_filter`, `asl_log`, `asl_vlog` and the no-op
  setters. Log records are written to the i2D64 log rather than the host
  syslog, and `asl_send`/`asl_set_query` still return success without
  storing message dictionaries.
- Objective-C protocol conformance is read from guest class metadata
  (`class_ro_t.baseProtocols`, plus inherited protocols from
  `protocol_t.protocols`). Classes created by the HLE layer have no
  metadata to inspect and answer `YES` to `conformsToProtocol:`.
- `objc_setHook_getClass` is honored: the installed hook is consulted for a
  class name the emulator does not know before the synthetic-class fallback
  (Swift runtime hooks use it to resolve Swift classes by unmangled name).
  A NO answer still yields a synthesized class, unlike stock libobjc which
  returns nil.
- HLE-synthesized UIKit classes are linked by the name-based
  `objc::builtin_superclass` table (UINavigationController -> UIViewController
  -> UIResponder, UIButton -> UIControl -> UIView -> UIResponder, ...) so
  inherited selectors resolve for guest subclasses. The table covers only
  common UIKit classes; methods stay sparse and an unknown selector returns
  nil (logged once per class+selector, capped at 96 distinct selectors).
  Missing methods observed on BiliBili 8.89.0 that remain gaps:
  NSURLSession/NSURLSessionConfiguration (HLE has no Foundation/CFNetwork
  networking layer at all), and the `GTMSessionFetcherUserDefaultsFactory`
  class methods (that class is not in the binary's `__objc_classlist`, so the
  emulator only has an empty synthetic class for it).
  `NSMapTable`/`NSHashTable`/`NSPointerArray` reuse the dictionary/array object
  storage with strong references (no weakness), and
  `NSOperationQueue`/`NSBlockOperation` run on the HLE main-queue drain
  rather than a worker scheduler.
- Availability checks (`_availability_version_check` and the compiler-rt
  builtins around it) answer from the emulated version in
  `Settings::ios_version`; the OS build string stays a fixed placeholder.
- `NSException` cannot unwind: `raise` logs the exception name and
  formatted reason and returns to the caller.
- libxml2 is a builder-only subset (`crates/i2d64-hle/src/xml.rs`). Documents
  created by `xmlNewDoc` are opaque to the guest, parsing entry points
  (`xmlReadMemory`, XPath, `xmlTextReader*`) stay unimplemented.
- Darwin malloc zones (`<malloc/malloc.h>`) are emulated on top of the guest
  heap: `malloc_default_zone`/`malloc_create_zone` return a synthesized
  `malloc_zone_t` whose function slots dispatch to the same handlers as the
  exported `malloc_zone_*` functions, `malloc_zones` starts as a two-zone
  array (default + purgeable) and grows as zones are created, and
  `malloc_get_all_zones` returns that array. `malloc_logger` is a writable
  cell but the emulated allocator never calls it (allocation monitors such as
  OOMDetector install their hook there and see no callbacks);
  `malloc_zone_statistics` reports whole-heap totals for every zone and the
  `introspect` table (heap enumeration) is NULL. Zone function pointers are
  looked up when the zone is built, which is why zones are created lazily at
  the first zone call rather than in `libc::init`.
- Filesystem type queries are synthesized: `statfs`/`fstatfs`/`getmntinfo`
  always report one local APFS volume (4 KiB blocks, 64 GiB total with 32 GiB
  free, mount point "/", `f_owner` = the emulated uid 501) for the sandbox;
  no real host mount information is exposed.
- CoreFoundation allocators are advisory only:
  `CFAllocatorGetDefault`/`CFAllocatorCreate` return NULL
  (`kCFAllocatorDefault`) and custom allocator callbacks are never invoked.
  The CF container callback tables (`kCFTypeDictionaryKeyCallBacks`, ...) are
  zeroed tables, and HLE containers use their own object model, so
  app-provided retain/release/equal/hash callbacks in
  `CFDictionaryCreateMutable` and friends are ignored.
- User-database queries are synthetic: `getpwuid`/`getpwnam`/`getpwuid_r`
  describe the single "mobile" account (uid/gid 501, home = sandbox root,
  shell `/bin/sh`); no host account information is exposed.
- `pthread` functions are not yet registered (the pthread module
  lands with threading support). Guest code calling them hits the
  unimplemented path.
- `libxml2` is a builder-only subset (`crates/i2d64-hle/src/xml.rs`):
  `xmlNewDoc`, `xmlNewNode`, `xmlNewChild`, `xmlAddChild`, the property
  setters, the content setters, `xmlNodeDump` and `xmlDocDumpMemory*`.
  Documents the guest builds get serialised back to text; parsing
  (`xmlReadMemory`, XPath, schemas) is not implemented, and `xmlDocDumpMemory`
  always emits UTF-8 regardless of the requested encoding.

## Processes & signals

- Single-process model: `fork` returns ENOSYS, `execve` returns
  ENOEXEC, `wait4` returns ECHILD, `popen` is unimplemented.
- Signals are not delivered asynchronously. `kill`/`raise` to self
  with a guest handler installed log a warning and drop the signal;
  default-action fatal signals terminate the guest with
  `128 + signo` (SIGABRT writes a crash report instead).
- `Settings::ignore_guest_abort` turns `abort()` and a default-action
  SIGABRT into a logged, budgeted no-op (`ABORT_RETURN_LIMIT` per run,
  8 by default) instead of ending the session. The guest resumes in a
  frame that assumed `abort()` never returns, so it can fall over a few
  instructions later; the budget bounds that gamble, it does not remove it.
- Byte-range record locking (`F_GETLK`/`F_SETLK`) returns ENOSYS.
- `sigsuspend` returns EINTR immediately (no signal can wake it).

## GCD & threads

- `dispatch_async` blocks are all queued on the main queue and drained on the
  frame tick (the R59 per-queue workers were reverted for frame-time cost).
  To keep start-up code that dispatches work and then blocks waiting for it
  from deadlocking before the first tick, the main guest thread now drains
  queued blocks while blocked in `dispatch_semaphore_wait`,
  `dispatch_group_wait`, `sem_wait`/`sem_timedwait`, `pthread_join`, and while
  another thread owns a `dispatch_once`/`__cxa_guard_acquire` or libc++
  `call_once` initializer. Waits in `pthread_cond_wait` and
  `pthread_mutex_lock` still block without draining because the waiting
  thread may hold the mutex the queued block needs.
  `dispatch_after`/`dispatch_after_f` blocks wait for their monotonic-ns
  deadline (from `dispatch_time`/`dispatch_walltime`) and are released by the
  per-frame `drain_main_queue`, not while the main thread is blocked in a wait.
- Every guest thread parked in a blocking HLE wait records itself so a watchdog
  report can name it even though a blocked call never completes a normal
  recent-calls entry: crash reports append `<blocked> [tid N] name (pc 0x..)
  (N ms, M queued block(s) drained)` lines to the recent-calls list, main
  thread first and then workers, with each wait's own drained-block count.
  Recorded waits: the dispatch/POSIX latch waits above, `pthread_join`,
  `pthread_cond_wait` / `std::condition_variable::wait`,
  `pthread_mutex_lock` / `std::mutex::lock`, `pthread_rwlock_*`,
  `semaphore_wait`, `mach_msg(receive)` and the once/guard initializer waits.
  `mach_msg` receive loops also drain queued main-queue blocks while they
  wait.
- Network host calls (`connect`/`bind`/`listen`/`accept`/`shutdown`/
  `getsockname`/`getpeername`/`sendto`/`recvfrom`/`sendmsg`/`recvmsg`/
  `get`/`setsockopt`/`getaddrinfo`), `sleep`/`usleep`/`nanosleep`, `select`,
  `poll` and `kevent` record the same per-thread breadcrumbs while their host
  call runs, so a worker stuck there shows up in a watchdog report too.
  `select`/`poll`, `read`/`write` and `NSThread sleepForTimeInterval:` release
  the environment lock while the host call blocks. The stdio path
  (`stdio_fill`/`write_all_guest_fd`) still holds the lock across host I/O.
- Crash reports also carry one `<thread> [tid N] last HLE call name (pc 0x..)`
  line per worker thread seen so far (the main thread is omitted because its
  calls are already in the recent-call list), showing that a worker exists and
  what it last did even when it is spinning in guest code or blocked outside
  an instrumented wait.
- libc++'s `std::shared_mutex` / `std::shared_timed_mutex`
  (`std::__1::__shared_mutex_base`) are backed by the same host rwlock state
  as `pthread_rwlock_t`, keyed by the guest object address; the constructor
  resets stale state for that address. The class is non-virtual and every
  operation is an exported method, so no libc++ inline code inspects the
  object's internal mutex/condition_variable/state-word layout. Blocking
  writer/reader acquisition is recorded under the generic
  `pthread_rwlock_lock` breadcrumb label.

## Swift

- The Objective-C -> Swift dictionary bridge
  (`Dictionary._unconditionallyBridgeFromObjectiveC`) handles only
  `[String: String]` (the `ProcessInfo.environment` case): it builds the
  native Swift 5.9 `Dictionary<String, String>` storage the app's inlined
  lookups read (count +0x10, scale +0x20, hash seed +0x28, keys +0x30,
  values +0x38, inline bucket bitmap +0x40), hashing keys with HLE's SipHash
  (`String.hash(into:)` appends the UTF-8 bytes through the `_TailBuffer`
  layout). Other key/value type pairs get an empty dictionary. The
  dictionary supports inlined count/subscript/equality paths only; generic
  stdlib `Dictionary` operations (iteration via `_NativeDictionary.makeIterator`,
  insertion/removal, `Dictionary(_:)` literal init) are still missing
  symbols.
- `_DictionaryStorage.allocate(capacity:)` creates storage with generously
  sized per-bucket keys/values arrays (64 bytes per bucket, 32 above capacity
  4096) because the element strides are not stored in the storage's header and
  guest code uses its own compile-time strides. The storage layout matches
  Swift 5.9's inlined lookup (count, scale, seed, keys, values, inline bucket
  bitmap) and its capacity field at +0x18 (3/4 of the bucket count).
  `_DictionaryStorage.resize(original:capacity:move:)` returns an empty
  storage carrying the original's seed because the guest's specialized caller
  re-inserts the old entries itself; mutation paths that need
  `_DictionaryStorage.copy/convert`, `_NativeDictionary` insert/remove or
  iteration are still missing symbols.
- The Swift empty-collection singletons (`__swiftEmptyArrayStorage`,
  `__swiftEmptyDictionarySingleton`, `__swiftEmptySetSingleton`) are real empty
  storage objects with pinned refcounts; initializing a collection from `[:]`
  or `[]` and only reading it works, but mutating it goes through the still
  missing `_NativeDictionary`/`_SetStorage` mutation symbols (`ensureUnique`,
  `copy/resize`, `makeIterator`).
- `Optional<Wrapped>` metadata is synthesized from the wrapped metadata's VWT
  (extra inhabitants present: same layout; otherwise one appended tag byte).
  A wrapped type whose metadata is an HLE dummy without a usable VWT falls
  back to a one-word optional, so optionals of larger value types seen through
  such metadata can be undersized. String/NSString bridging only covers
  content HLE can read through `read_nsstring`.
- Diagnostics for a non-crashing splash hang: the watchdog now reports after
  90 s without a guest-presented first frame, and the session log carries a
  level-independent header plus a 10 s heartbeat
  (`stage/frames/guest_presented/hle_calls/last`). The heartbeat only lists
  HLE calls when logging is at least "On" (trace ring enabled).
- Imported Swift value-type metadata is synthesized from a small layout table
  (`swift_value_layout` in `crates/i2d64-hle/src/swift.rs`) because
  libswiftCore/libswiftFoundation/libswiftDispatch are HLE-backed. Struct/enum
  metadata accessors (`$s...VMa` / `$s...OMa`) get a synthesized metadata
  record with a value witness table (size, stride, POD flags) and the right
  `MetadataKind`; unknown types fall back to a 16-byte/8-aligned POD box, and
  no field-offset vectors or protocol witness tables are materialized, so
  generic code relying on the exact stride of a larger value type can still
  misbehave. Class metadata accessors (`$s...CMa`) are not synthesized.
  `String(format:)` formats only integer conversions; other conversions and
  width/flags are copied verbatim.
- `libswiftCore` and `libswift_Concurrency` are routed to HLE, so only the
  non-inlinable stdlib entry points can be answered. `Hasher.init()` and
  `Hasher.init(_seed:)` are implemented (`crates/i2d64-hle/src/swift.rs`) and
  write the frozen 72-byte `Hasher` layout that the app's inlined `combine` /
  `finalize` code reads. The execution seed is our own random value (zeros when
  `SWIFT_DETERMINISTIC_HASHING=1`), so hash values are stable within a run but do
  not match Apple's.
- `Hasher.combine(_:)` and `Hasher.finalize()` are implemented too, so a hasher
  can be driven entirely through HLE. Hashes are computed exactly like the
  stdlib (SipHash-1-3 over the tail-and-byte-count word), so they still differ
  from Apple's only through the execution seed.
- `Hasher.finalize()` and `Hasher.combine(_:)` follow the stdlib schedule, but
  `String.append` of more than seven bytes hits the multi-byte `_TailBuffer`
  path, which is not modelled; shorter appends are.
- `StringProtocol.components(separatedBy:)` (`$sSy10FoundationE10components11separatedBy...`,
  the entry point `ellekit.print` calls) is implemented, together with the
  frozen value layouts it needs (`crates/i2d64-hle/src/swift.rs`). Swift
  `String` values are read from the small, immortal tail-allocated, native
  tail-allocated and NSString-bridged forms; strings produced by HLE are small
  or immortal tail-allocated values. Results are built as native
  `_ContiguousArrayStorage<String>` (count at +16, `(capacity << 1)` at +24,
  elements at +32) whose class metadata word is a stable dummy block. The
  emulator never runs Swift deinit, so the produced storage is not freed.
- Shared (non-bridged) string storage and UTF-16 foreign strings are not
  modelled. A call whose `self` or separator is not a `String` (a cached
  generic value, a `Substring`) logs a warning and answers with a valid empty
  array (or treats an unreadable separator as empty) instead of misreading the
  value.
- Protocol witness dispatch thunks (`...Tj`) are implemented for
  `CustomStringConvertible.description`: `Self` metadata in x0, the witness
  table in x1, indirect `self` in x20, the `String` result in x0/x1. A
  conformance whose witness table and implementation live in a loaded guest
  image is dispatched for real. For the stdlib primitives
  (`Int`/`UInt`, their `Int8`..`UInt64` widths, `Bool`, `Float`, `Double`,
  `String`) the witness table is a missing-data trampoline and the
  implementation is in libswiftCore, so the HLE produces the text itself
  (floating point uses Rust's shortest-round-trip formatting, which is not
  identical to Swift's for every value). Any other `Self` logs once and
  returns an empty string.
- `String.append(_ other: String)` (`$sSS6appendyySSF`, the string
  interpolation step in `ellekit.print`) is implemented: `self` is the
  mutating method's pointer in x20 and the 16-byte argument is passed in
  x0/x1. Appending decodes both Strings, concatenates and writes a fresh
  small or immortal String value back into `self`; the replaced storage is
  leaked, like every other Swift allocation here. Other String mutators and
  generic `append(contentsOf:)` are not implemented.
- Metadata accessors (`...Ma`) for Foundation's resilient structs are
  answered for `String.Encoding` (`$sSS10FoundationE8EncodingVMa`): the
  accessor returns complete metadata for the 8-byte `rawValue: UInt` POD
  struct with an HLE-built value witness table (eight witnesses backed by
  trampolines into `i2d64_swift_vwt_*` handlers, size/stride/flags at 0x40).
  The nominal type descriptor word is left null. The `.utf8` value accessor
  and the String/Data overlay functions that consume the value are separate
  symbols and are not implemented here.
- `String.init(describing:)` (`$sSS10describingSSx_tclufC`, the unconstrained
  generic entry used when the static type is `Any`, as in `ellekit.tprint`'s
  loop) is implemented as a description rather than the stdlib's
  `_print_unlocked`: x0 points at the value and x1 is the `Subject` metadata;
  for `Any` the 32-byte existential container is decoded (three-word value
  buffer, dynamic metadata at +24). `String`, the fixed-width integers,
  `Bool`, `Float` and `Double` are formatted; any other type logs once and
  yields an empty String, since protocol conformance lookup and Mirror-based
  reflection are not modelled.
- `swift_setDeallocating` is implemented: it clears the strong-extra count
  and sets the `IsDeiniting` bit in the 64-bit inline refcount word
  (`RefCount.h` layout), leaving immortal and side-table objects alone.
  `swift_initStackObject` and `swift_initStaticObject` now write the
  standard object header (metadata word plus `RefCountBits(0, 2)` /
  immortal refcounts) that the guest's inlined reference-count code reads.
  The deinit body itself and `swift_deallocObject` are separate symbols; the
  emulator never frees Swift heap storage.
- `swift_arrayDestroy` is implemented: for a materialized guest element
  metadata it reads the value witness table (POD check, stride, `destroy`
  witness) and calls the `destroy` witness per element, as `Array.cpp` does.
  Stdlib element metadata is a missing-symbol trampoline in an HLE session
  (e.g. the `[Any]` in `ellekit.print`), so destruction of those elements is
  skipped with a one-time log; because retain/release are no-ops here that
  leaks rather than corrupts.
- Any other `$s...` symbol still stops the run as unimplemented.

## C++ runtime

- `__cxa_atexit` is not yet hooked up; static destructors do not
  run at exit. Plain C `atexit` works.

## Environment

- The guest `environ` is seeded from the host process environment
  at startup. The Android shell should narrow this down before
  guest code runs.

## aarch64 test-mode unwind

- In test/desktop mode (`panic_on_stop`), a guest `exit()` or
  unimplemented-symbol stop unwinds through the host-side dispatch
  path. Unwinding through the hand-written assembly trampolines is
  not possible (no CFI), so real guest runs terminate the guest
  process instead (correct on Android, where the guest has its own
  process). Tests that call dispatch host-side are unaffected.
