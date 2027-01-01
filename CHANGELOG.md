## Round 91 — compact unwind: synthesize personality + LSDA from `__unwind_info`

The Round 90 probe showed the frame chain the host unwinder walks:
`probe → 0x14bfc591c → 0x14bfc58e8 → 0x145229aa0 → 0x1453478e8 →
0x14b94c19c → 0x14bef3d7c` then stops, and still no `[eh] personality #`
call. Mapping those addresses to the compact unwind entries found the real
bug: `__unwind_info` encodings carry **architecture-independent flags** -
`UNWIND_HAS_LSDA` (0x40000000) and `UNWIND_PERSONALITY_MASK` (0x30000000):

- `0x145229aa0` / `0x1453478e8`: `0x04000003` / `0x04000007` (frame CFI,
  no LSDA - these frames really have no handler);
- `0x14b94c19c`: `0x5400001f` = frame + **HAS_LSDA + personality index 1**;
- `0x14bef3d7c`: `0x54000001` = frame + **HAS_LSDA + personality index 1**,
  LSDA at image+0x1a6301c4 (inside `__gcc_except_table`, verified).

The section's personality array is `[0x1b092608, 0x1b093008, 0x1b0908d0]`:
index 0 is the same `__gxx_personality_v0` GOT slot the eh_frame CIEs use,
index 1 is the `__objc_personality_v0` GOT slot, index 2 is a guest
pointer. HLE's synthetic FDEs for compact entries had **no personality and
no LSDA** (they only reproduced the CFI), so the two K/N runtime frames with
the catch handlers were unwound *past* - the host unwinder never called any
personality, found no handler and terminated. The frame chain stopping at
`0x14bef3d7c` is the same defect: its FDE had no LSDA/personality and the
step gave up at the frame that should have caught.

Fixes:

- `parse_unwind_entries` now reads the header's personality array and the
  per-function LSDA index arrays, and returns `CompactEntry` records with
  `personality_slot` and `lsda` (both image-relative) for `UNWIND_HAS_LSDA`
  entries ([eh.rs:935](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L935>),
  [eh.rs:945](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L945>));
- `build_fde_blob` emits one synthetic CIE per distinct personality: the
  existing minimal CIE for plain frames, and a `zPLR` CIE (absptr
  personality resolved through its pointer slot after fixups, absptr pc
  encoding) for entries whose encoding carries a personality; those FDEs
  carry the LSDA pointer as augmentation data
  ([eh.rs:1120](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L1120>));
- HLE now implements `__objc_personality_v0` as the same host-personality
  forwarder as `__gxx_personality_v0`, so compact personality index 1 binds
  to a callable host stub instead of an auto-stub
  ([dispatch_pthread.rs:7333](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L7333>)).
  The "N with LSDA/personality" count and the resolved personality list are
  logged next to the compact-unwind summary
  ([eh.rs:1304](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L1304>)).

- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`; a Python replay of the LSDA/personality
  arrays confirms the two K/N frames' LSDA targets lie in
  `__TEXT,__gcc_except_table` and personality index 0/1 resolve to the
  `__gxx_personality_v0` / `__objc_personality_v0` slots.

## Round 90 — compact-unwind FDEs now visible; unwind probe + Kotlin exception decode

Round 89's little-endian fix worked: bili-universal's compact unwind parses
(647,477 synthetic FDEs from FRAME/FRAMELESS entries + 15,533 eh_frame),
the throw is forwarded again, and
`_Unwind_Find_FDE(0x14bfc591c) -> 0xb400006c363c5bb1` shows the host
unwinder now finds the FDE for the throwing frame. The CFI for the
Kotlin/Native prologue style was checked against the binary (FRAME with
x19..x24 pairs, matching the frame layout of the synthetic FDE rules).

Still `HOST std::terminate reached` with **no** `[eh] personality #…` line,
so the unwinder never invoked any personality while walking: either the
stack genuinely has no C++ catch (the Kotlin exception escapes the
`KntrGripper_booterKt.createGripperComponentHolder` ObjC-export boundary) or
the walk breaks at a frame without usable CFI before reaching one. The
guest's terminate handler then stalls (60 s watchdog).

New diagnostics (no behavioural change to the forwarding path):

- `log_kotlin_exception`: at `__cxa_throw` for an `ExceptionObjHolderImpl`,
  read +8 (tagged Kotlin reference), log the throwable's ObjC-exported
  class name and try to decode candidate Kotlin `String` fields (length at
  +8, UTF-16 at +12/+16) ([dispatch_pthread.rs:2685](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2685>));
  this should reveal the Kotlin exception type/message behind the throw;
- a **throw probe**: if the host libunwind has `_Unwind_Backtrace` and an
  FDE for the probe, the throw tail-forwards to `i2d64_cxa_throw_probe`,
  which dumps every frame the host unwinder sees (`[eh] frame ip=…`) and
  then calls the real host `__cxa_throw`; if the probe has no FDE (or the
  APIs are missing) it falls back to the direct tail-forward exactly as
  before ([dispatch_pthread.rs:2738](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2738>)).
  The probe's own FDE lookup is logged (`throw probe FDE at …`).

- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`; both affected eh.rs unit tests updated
  earlier pass the decoder formats.

## Round 89 — `__unwind_info` byte order (compact unwind now parsed)

Round 88's diagnostics settled the binding question: all 45 CIEs with an
imported personality resolve through the GOT slot `0x15b092608` to the same
non-zero host-stub value (`0x1203ac580`) - no zero slots. With the corrected
DW_EH_PE constants the throw is now *contained* with
`from pc 0x14bfc591c which no registered unwind entry covers` - HLE's own
FDE table has no entry for the throwing function.

Root cause: `__TEXT,__unwind_info` (Apple's compact unwind) is stored
**little-endian** in this Xcode 15-built binary, and `parse_unwind_entries`
read it big-endian. The version word 1 was read as 0x01000000, the parser
bailed, and every image reported `0 synthesizable compact entries` - so
only the 15,533 DWARF-mode `__eh_frame` FDEs were registered. Parsing
bili-universal's section (LE) finds 815,572 entries: 15,528 DWARF-mode
(matching the eh_frame FDE set), 644,723 FRAME, 153,936 FRAMELESS, 1,385
empty. The throwing function `0x10bfc58e8..0x10bfc5984` is a compact-only
FRAME entry (`0x04000001`) - it has no `__eh_frame` FDE at all, so the
unwinder could not step past the first guest frame. That is why the
forwarded personality was never invoked and no catch was found.

Fix: `parse_unwind_entries` now detects the byte order from the version
word (little-endian for modern binaries, big-endian for older ones) and
reads every header/page field with the chosen order
([eh.rs:924](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L924>)). The
compact entries are turned into synthetic FDEs by the existing
`register_compact_unwind` path ([eh.rs:1089](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L1089>)),
including the throwing frame's CFI, so unwinding should now reach the
Kotlin/Native catch frames whose DWARF-mode FDEs carry the `zPLR`
personality.

- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`;
  a Python replay of the same LE parser over the extracted binary confirms
  the entry count and that `0x10bfc591c` falls in the compact entry
  `0x10bfc58e8..0x10bfc5984`.

## Round 88 — DW_EH_PE constants, personality-slot + Find_FDE diagnostics

The Round 87 run no longer crashes; it ends in the 60 s watchdog. The log
shows what the forwarded unwinder actually did:

- `HOST std::terminate reached: a forwarded guest C++ exception was not
  caught by any handler` — the host unwinder found no catch anywhere;
- no `[eh] personality #…` line at all — the forwarded personality was never
  invoked (not one frame produced HANDLER_FOUND / INSTALL_CONTEXT). The guest
  FDEs' personalities were never consulted (or the host unwinder never found
  a guest FDE);
- afterwards the guest's terminate handler (Kotlin/Native's, installed via
  `std::set_terminate` at `+0x10bfbb414`) ran: `std::current_exception()`
  returned null so it took the no-exception path and then stalled in K/N's
  shutdown/lock code (main thread makes no more HLE calls); the watchdog
  ended the session.

Binary inspection of the CIE used by the Kotlin/C++ code: augmentation
`zPLR`, personality encoding `0x9b` = `DW_EH_PE_indirect|pcrel|sdata4`
through the GOT slot at `0x11b092608` (bound to `__gxx_personality_v0`),
LSDA encoding `0x10`, FDE encoding `0x10`.

Found and fixed a real decoder bug in `eh.rs`: the `DW_EH_PE` format
constants were the old pre-GNU values (`sleb128/sdata2/sdata4/sdata8` =
0x05..0x08) instead of 0x09..0x0c, so every `sdata4` field (including the
`0x9b` personality pointer and the FDE ranges of those functions) failed to
decode - these were the ~307 FDEs reported as "pc-ranges unparsed" (which
also made `covers_pc` permissive). Constants fixed, SLEB128 now decoded as
signed, CIE v3 return-address register read as ULEB128
([eh.rs:283](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L283>)).

New diagnostics for the next run:

- at image load, the first CIEs with an imported personality log their
  encoding, slot address and the **bound slot value**
  (`eh personality CIE …: enc=… slot=… value=… (bound / ZERO - slot not
  bound)`), plus `eh personalities: N CIE(s) …, M with a zero slot value`
  ([eh.rs:408](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L408>),
  [eh.rs:598](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L598>));
- at throw time HLE asks the host unwinder itself
  `_Unwind_Find_FDE(guest_lr)` and logs the result
  ([dispatch_pthread.rs:2702](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2702>)).
  A zero result means dynamic FDE registration is not visible to the host
  libunwind; a non-zero result with a zero personality slot means the
  binding, not the lookup, is at fault.

- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`; the two affected eh.rs unit tests were
  updated to the real `0x1b`/`0x0b` encodings.

## Round 87 — personality/terminate diagnostics, host mapping for fault PCs

The Round 86 build crashes at the same place (SIGILL at `0x6c7c2d2904`,
`PC == LR`, main-thread SP, outside every guest image). Two facts from the
logs:

- no `_Unwind_Resume` line appeared, so the cleanup-pad path was never
  reached; the `_Unwind_Resume` no-op was not what triggered this crash;
- no `[eh] handler found` / `[eh] install landing pad` line appeared either,
  i.e. the forwarded personality never reported HANDLER_FOUND or
  INSTALL_CONTEXT during the whole throw.

Either the personality is not being called at all, or it runs without ever
matching a handler and the process dies after the unwinder gives up. To tell
these apart (and to know whether the crash PC is host library code or guest
data), this round adds:

- every forwarded personality invocation is logged as
  `[eh] personality #n version=… actions=… frame=… -> ret` (first 64 calls)
  ([dispatch_pthread.rs:2832](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2832>));
- the crash report prints the host `/proc/self/maps` line covering a PC that
  is outside all guest images (`Host mapping at PC: <range> <perms> <path>`)
  ([env.rs:40](<E:/Project/i2D64/crates/i2d64-core/src/env.rs#L40>)), so the
  next report says whether `0x6c…` is libc++_shared/HLE host code or guest
  heap data;
- `std::set_terminate` (`_ZSt13set_terminatePFvvE`, previously an auto-stub)
  is forwarded to the host C++ runtime ([dispatch_pthread.rs:2817](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2817>)).
  HLE keeps a logging terminate wrapper installed that logs
  `HOST std::terminate reached: a forwarded guest C++ exception was not
  caught by any handler` and then calls the guest's handler, so a
  no-handler-found outcome is distinguishable from a bad jump
  ([dispatch_pthread.rs:2803](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2803>)).

- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` (env.rs/eh.rs copied into the check
  workspace).

## Round 86 — `_Unwind_Resume` forwarding, personality landing-pad logging

Round 85 worked: the guest's throw now reaches HLE's host unwinder instead
of recursing in the libc++abi `__cxa_throw` forwarder. The log shows
`guest threw a C++ exception N12_GLOBAL__N_122ExceptionObjHolderImplE ...,
thrown from bili-universal+0xbfc591c` — Kotlin/Native's runtime throws a
Kotlin exception (`ExceptionObjHolderImpl`) during module bootstrap (the
disassembly of the throw wrapper at `+0xbfc58dc` calls
`__cxa_allocate_exception(0x10)` then `__cxa_throw`). The next crash is
`SIGILL` at `0x6c7f32e904`, a heap address outside all images, with
`PC == LR` and the main thread's SP — the unwinder delivered control to a
garbage landing pad, or a cleanup landing pad fell through after returning
from `_Unwind_Resume`.

Concrete bug found: `_Unwind_Resume` was registered as `s_pthread_ok`, i.e.
a no-op returning 0. Kotlin/Native's per-frame exception handlers and C++
cleanup landing pads call `_Unwind_Resume` (noreturn) to continue phase-2
unwinding; with a no-op they fall through into unrelated code, which fits a
jump to a heap address. Fixed:

- `HostEh` now resolves `_Unwind_Resume` (and `_Unwind_GetIP`) from the same
  library it takes `__cxa_throw` from ([eh.rs:97](<E:/Project/i2D64/crates/i2d64-hle/src/eh.rs#L97>));
- `_Unwind_Resume` tail-forwards to the host unwinder (same tail-forward
  trampoline as `__cxa_throw`, so the unwinder sees the landing-pad frame
  directly), logging the exception pointer and caller
  ([dispatch_pthread.rs:2777](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2777>));
- the forwarded personality now logs `[eh] handler found at frame <ip>`
  (phase 1) and `[eh] install landing pad <ip> (frame <ip>)` (phase 2), so
  the next report shows every unwound frame and the chosen landing address
  ([dispatch_pthread.rs:2795](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2795>)).

Still open: NSURLSession, `GTMSessionFetcherUserDefaultsFactory` (the
`NSClassFromString` placeholder behaviour), `BFCOnlineConfigPreferences
configDict`, and `backtrace`/`backtrace_symbols` are still no-ops (empty
Kotlin exception stack traces, not fatal).
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` (copying `eh.rs` into the check
  workspace; the sync script does not list it).

## Round 85 — weak definitions in `dlsym`/binds (`__cxa_throw` forwarder recursion)

After Round 84 the Kotlin/Native runtime gets past the protocol lookup (the
ObjC sends now include `[AccessibilityRoot _kotlinObjCClassData]`,
`[AccessibilityElement _kotlinObjCClassData]`,
`[ComposeHostingViewController _kotlinObjCClassData]`, ...), the GC Timer
thread is running, and then the guest throws a C++ exception. The crash is a
SIGSEGV at `bili-universal+0x5179554 (__cxa_throw)` with SP at the bottom of
the main thread's stack (0x400000000): the app's `__cxa_throw` is a weak
static-libc++abi forwarder that resolves the real implementation with
`dlsym(RTLD_DEFAULT, "__cxa_throw")` and calls it. HLE's `dlsym` returned the
guest's own forwarding symbol, so it recursed until the stack overflowed.

Fix: model dyld's weak-vs-strong precedence.

- The loader now records exported definitions that are weak (`N_WEAK_DEF` in
  the symtab, `EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION` in the export trie) in
  `Environment::weak_symbols` ([env.rs:485](<E:/Project/i2D64/crates/i2d64-core/src/env.rs#L485>)).
  A strong definition replaces a weak one; the first strong definition still
  wins.
- `LoaderResolver` and `dlsym` skip a weak guest definition and prefer a
  strong HLE data variable / host implementation (the emulated system
  library); the weak guest definition remains the fallback
  ([loader.rs:234](<E:/Project/i2D64/crates/i2d64-core/src/loader.rs#L234>),
  [dispatch_pthread.rs:2326](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L2326>)).
  `__cxa_throw` now resolves to HLE's real EH-forwarding handler.
- `Environment::is_weak_symbol` uses the same leading-underscore tolerance as
  `lookup_symbol`.

With this, the C++ exception thrown during Kotlin startup should unwind
through HLE's EH forwarding instead of crashing; the next report will show
whether the guest handles it (and what the Kotlin exception was) or whether a
new missing symbol/selector appears.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` (core + hle synced into the check
  workspace).

## Round 84 — protocol introspection (Kotlin/Native runtime assert), CFRunLoopPerformBlock

After Round 83 the Kotlin bootstrap actually runs: the last ObjC sends show
`[KntrGripperComponentBooter createGripperComponentHolder] ->
[KntrGripper_booterKt createGripperComponentHolder] -> [KntrBase class] ->
...`. The guest then aborts with the Kotlin/Native runtime assert
`unable to find method in Objective-C protocol`. The immediately preceding
auto-stub is `_protocol_getMethodDescription` (returned 0). The protocol it
queried is `HasKotlinObjCClassData`, whose required instance method
`_kotlinObjCClassData` lives at `protocol_t + 24` in the image; the Kotlin
runtime needs the `{SEL, types}` description to register its classes.
(The `RUST PANIC` lines at `env.rs:1553` / `abi.rs:552` are the intentional
panic-on-stop propagation of the guest abort, not a separate host bug.)

Implemented in `objc.rs`:

- `protocol_getMethodDescription` (search required/optional × instance/class
  method lists, then inherited protocols; absolute and relative method-list
  layouts) ([objc.rs:2071](<E:/Project/i2D64/crates/i2d64-hle/src/objc.rs#L2071>));
- `protocol_copyMethodDescriptionList`, `protocol_getProperty`,
  `protocol_copyPropertyList`/`protocol_copyPropertyList2`,
  `protocol_copyProtocolList`, `protocol_isEqual`;
- `class_copyProtocolList` (was returning an empty list),
  `class_addProtocol` (was wired to `respondsToSelector`),
  `protocol_conformsToProtocol` now follows protocol inheritance;
- `objc_getProtocol` returns the real `protocol_t *` from a protocol registry
  built while loading each image's `__objc_protolist` (unknown names keep the
  old class-shaped stub);
- `CFRunLoopPerformBlock` queues the block on the main queue
  ([foundation.rs:2596](<E:/Project/i2D64/crates/i2d64-hle/src/foundation.rs#L2596>),
  [dispatch_pthread.rs:138](<E:/Project/i2D64/crates/i2d64-hle/src/dispatch_pthread.rs#L138>));
  previously an auto-stub;
- `-[NSString stringByReplacingPercentEscapesUsingEncoding:]` decodes `%XX`
  bytes as UTF-8.

Still open: NSURLSession/GTMSessionFetcher HTTP stack,
`-[BFCOnlineConfigPreferences configDict]`, and the
`NSClassFromString` placeholder-class behaviour (`GTMSessionFetcher` itself
has `+fetcherUserDefaults`; the "Factory" class does not exist statically).
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`.

## Round 83 — inherited `+initialize` (Kotlin/Native), navigation/tab containers

The second session log shows the Round 82 fix worked: the root view is now
registered (`root_vc=BFCApplicaitonDelegateNavigationViewController`,
`root_view=UIView`, `root_view_registered=true`), but it has no subviews.
That root controller is a `UINavigationController` subclass, and HLE had no
navigation/tab container implementation at all. Two root causes:

- **`+initialize` was only sent to the class that defines it.** Objective-C
  sends `+initialize` once per class (inherited implementation, receiver = the
  subclass being initialized). Kotlin/Native's `KntrBase +initialize` is what
  registers every exported Kotlin class's ObjC methods with `class_addMethod`
  (it looks up the class's metadata by `class_getName(self)`). Since only
  `KntrBase` itself was initialized, `KntrGripper_booterKt` never got its
  class method and `+createGripperComponentHolder` answered nil. The static
  metadata confirms it: `KntrGripper_booterKt` has empty method lists while
  `KntrBase +initialize` loops over method tables calling `class_addMethod`.
  `ensure_class_initialized` now resolves `initialize` through the superclass
  chain and sends it with the class itself as receiver
  ([objc.rs:2766](<E:/Project/i2D64/crates/i2d64-hle/src/objc.rs#L2766>)).
- **Container controllers**: the child stack is stored in the controller's
  `array_val`; the selected child's view is attached under the container's
  view and other children are hidden
  ([metal_vk.rs:4246](<E:/Project/i2D64/crates/i2d64-hle/src/metal_vk.rs#L4246>)).
  Added `UINavigationController`: `initWithRootViewController:`,
  `pushViewController:animated:`, `popViewControllerAnimated:`,
  `setViewControllers:`/`setViewControllers:animated:`, `viewControllers`,
  `topViewController`; `UITabBarController`: `setViewControllers:`,
  `viewControllers`, `selectedIndex`/`setSelectedIndex:`,
  `selectedViewController`/`setSelectedViewController:`.

Also, `s_UIApplicationMain` now checks
`application:didFinishLaunchingWithOptions:` through the superclass chain
(`BiliAppDelegate` inherits it from `BFCApplicationDelegate`), so it no
longer sends the legacy `applicationDidFinishLaunching:` fallback and the
bogus `-[BiliAppDelegate applicationDidFinishLaunching:]` missing entry goes
away.

Remaining known gaps from the 9-selector list: NSURLSession/GTMSessionFetcher
HTTP (no TLS), `-[BFCOnlineConfigPreferences configDict]` (not in the ObjC
method lists/categories of the extracted images — likely a category in
`BilibiliVideoTools.dylib`), and
`+[GTMSessionFetcherUserDefaultsFactory fetcherUserDefaults]`: that class does
not exist statically; HLE's `NSClassFromString` synthesises a placeholder
class for every unknown name instead of returning nil, which turns a
`NSClassFromString` miss into a fake class and a missing-selector log
(`GTMSessionFetcher` itself does implement `+fetcherUserDefaults`).
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`. The test binary could not be linked
  here (`cc` missing), so the unit test suite still needs a local run.

## Round 82 — root-view registration, `viewDidLoad` gating, Foundation gaps

The session log's UI tree settled the question: `key_window=BiliWindow` is the
only `ViewNode`; the window has one subview (the root view controller's view)
but that view never got a node, so `composite_frame` had nothing to draw. The
missing-selector list (14 entries) plus a quick binary inspection showed:

- `BiliAppDelegate` inherits `application:didFinishLaunchingWithOptions:`
  from `BFCApplicationDelegate` (its own ObjC methods are only
  `launchingModulesWithApplication:options:` and `registerModules`), so the
  launch callback did run; the
  `-[BiliAppDelegate applicationDidFinishLaunching:]` miss is HLE's redundant
  legacy fallback call.
- `KntrGripper_booterKt` (Kotlin/Native) has no static ObjC methods; its
  `KntrBase` superclass has `+load`, so the runtime registers
  `createGripperComponentHolder` dynamically and HLE currently answers nil.
- `BFCOnlineConfigPreferences` only exposes `configName`/`shared` in its ObjC
  metadata (`configDict` lives elsewhere), and
  `GTMSessionFetcherUserDefaultsFactory` is not in the extracted images
  (likely `BilibiliVideoTools.dylib`).

Fixes in this round:

- `-[UIViewController view]` no longer keys `viewDidLoad` on `viewLoaded`:
  assigning `self.view` through `setView:` (e.g. a Swift `loadView` override)
  used to mark the view as loaded and skip `viewDidLoad` for good. The callback
  is now gated on a separate `viewDidLoadCalled` flag; the fast path also runs
  it when the view was already set.
- A view controller's view now always gets a `ViewNode` (screen-sized default
  frame): default views, `setView:`, `-[UIView init]`, and the
  `setBackgroundColor:`/`setHidden:` setters create one on demand. Previously
  only `initWithFrame:`/`setFrame:`/`addSubview:`/label text/image did, so a
  Swift `UIView()` root view stayed invisible even with children.
- `builtin_superclass` now maps `UITabBarController`, `UISplitViewController`,
  `UIPageViewController`, `UITableViewController`,
  `UICollectionViewController` and `UISearchController` to `UIViewController`
  (they were treated as plain `NSObject` subclasses).
- Foundation selectors from the missing list: `-[NSString pathComponents]`,
  `-[NSString stringByTrimmingCharactersInSet:]`,
  `NSCharacterSet` whitespace/newline/decimal-digit sets and
  `characterSetWithCharactersInString:`,
  `-[NSArray/NSMutableArray subarrayWithRange:]`,
  `-[NSPointerArray compact]` and its fast enumeration.
- The heartbeat's `session ui tree:` now prints `root_vc`, `root_view`,
  `root_view_registered` and marks subview ids that have no node as
  `(orphan)`, so the next run shows the controller/view class names directly.

Still open: the NSURLSession/GTMSessionFetcher HTTP stack (no TLS in HLE), the
Kotlin/Native runtime's dynamic method registration, and the
`BFCOnlineConfigPreferences.configDict` gap. Note the log's window frame was
956x440: the framebuffer was landscape at launch, so `UIScreen.bounds`
reported landscape points.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`.

## Round 81 — missing-selector list in reports; architecture notes

The 90 s watchdog report after the `dispatch_after` fix shows the app is
healthy but idle: `guest_presented=false`, `hle_calls=212480`, only the 5 s
YYCache trim timer running. The guest main thread is in fact inside HLE's
`run_interactive_loop` (started from `s_UIApplicationMain`), so "idle" means
the app returned from `didFinishLaunching` and its UIKit tree has no visible
content.

- The crash/watchdog report now includes `MISSING OBJC SELECTORS (n): ...`
  (first-hit, deduplicated, max 96) via a new
  `i2d64_log::missing_objc_methods()` accessor, in addition to the session
  log's INFO lines. This surfaces every UIKit/Foundation method the app
  called that HLE answered with nil.
- Rendering architecture (for the record): UIKit is emulated at the API level
  (`initWithFrame:`, `setFrame:`, `addSubview:`, `setBackgroundColor:`,
  `UILabel`/`UIImageView`/`UIButton`, `setRootViewController:`,
  `makeKeyAndVisible`), each view stored as a `ViewNode` and composited every
  frame by `composite_frame`. `SESSION_GUEST_PRESENTED` is set either by a
  Metal/GL present or by `composite_frame` when the key window has a visible
  non-window view with a background colour, text or image. There is no
  CALayer tree / CATransaction commit / `drawRect:` rasterisation, and no
  UIScene/UIWindowScene support; the app's Info.plist has no scene manifest,
  so the delegate+window path applies.
- Verified `i2d64-log` with `cargo check -p i2d64-log --target
  x86_64-unknown-linux-gnu --offline`.

## Round 80 — UIKit view-tree snapshot in the heartbeat

After the `dispatch_after` deadline fix the host-side timer spin is gone:
HLE calls dropped from ~67k/s to ~0-11/s, and the only recurring work is the
app's 5 s YYCache trim timer. `guest_presented` is still false, so the guest's
UIKit hierarchy has no visible non-key-window content (background colour,
text or image) and the emulator keeps showing the launch image. The app's main
thread is idle in its run loop.

To see what the app built (and whether a missing UIKit/Foundation selector is
why nothing is visible), the 10 s heartbeat now also logs:

- the UIKit view tree snapshot (`key_window`, view count, splash count, then up
  to 24 views: class name, object, frame, hidden, background alpha, text,
  image, subview count), refreshed at most once a second from
  `composite_frame` (`metal_vk::ui_tree_snapshot`);
- the recorded blocked HLE waits (`i2d64_log::blocked_calls`), if any.

The per-selector "no implementation for +[Class sel] - returning nil" INFO
lines (deduplicated once per selector) are now actually written to the session
log with Logging=On (Round 78 fixed the level default), so the next session
log lists every missing UIKit/Foundation method the app touched at startup.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`; the snapshot code is rustfmt-clean.

## Round 79 — `dispatch_after` honors its deadline (splash-hang root cause)

The new 90 s watchdog fired and produced the report: `guest_presented=false`,
`frames` (the emulator's own splash/present loop) at ~126 fps, but the guest
main thread was making ~67k HLE calls/s forever. The trace showed a repeating
`dispatch_time -> dispatch_get_global_queue -> dispatch_after` pattern, and the
LAST OBJC SENDS were YYDiskCache trimming and GTMSessionFetcher background
session scanning: both self-reschedule a 5 s timer with `dispatch_after`.
HLE's `s_dispatch_after` ignored the `when` argument and enqueued the block
immediately, so every self-rescheduling timer ran in a tight loop, starving
the app before it could draw its first frame.

- `DispatchPthreadState.delayed_tasks`: `dispatch_after`/`dispatch_after_f`
  now keep the block until the monotonic-nanosecond deadline
  (`dispatch_time`/`dispatch_walltime` already return that clock).
  `drain_main_queue` (once per emulator frame) moves due blocks into the main
  queue in deadline order; `DISPATCH_TIME_FOREVER` blocks never run.
- Test: a far-future `dispatch_after` stays pending across a drain and moves
  to the main queue once its deadline passes.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline`.

## Round 78 — splash-hang diagnostics: watchdog, session log, logging default

The app now runs without missing symbols (auto-stub off too) but stays on the
launch image; the user kills it with Back. The session log was 0 bytes with
Logging=On, so there were no diagnostics for the hang. Three fixes:

- **Logging default mismatch** (`SettingsScreen.loadPersisted`): the Logging
  radio displays "On" when `log_mode` is absent, but the legacy migration
  turned an absent mode (and absent old `trace_hle`/`verbose_log` switches)
  into "off". The `:game` process then ran at error level: its session file was
  created but every INFO line was dropped, leaving 0 bytes. Fresh settings now
  resolve to "on" (matching the UI) and are committed back; the radio writes
  with `commit()` (not async `apply()`) because the emulator reads the
  preference file from its own process at startup.
- **Watchdog gap** (`SessionWatchdog`): the "no visible frame" timeout only
  fired when the guest was idle (HLE call count unchanged), and the frame
  timeouts require the guest to have presented a frame. A guest that stays
  busy but never presents its first frame dodged every timeout and sat on the
  splash forever. Added a 90 s first-frame timeout: it now produces the normal
  report (with LAST HLE CALLS from the trace ring) instead of waiting forever.
- **Session log never empty / progress breadcrumbs**:
  `i2d64_log::force_file_line` writes one line regardless of level; the
  session header now records the effective `log_level`, `trace_hle`, `verbose`
  and `auto_stub`, so a mis-applied setting is visible in the file. A 10 s
  heartbeat logs `stage= frames= guest_presented= hle_calls= last=<last traced
  calls>` so a splash hang leaves evidence even without Verbose.
- Verified `i2d64-log` with `cargo check -p i2d64-log --target
  x86_64-unknown-linux-gnu --offline`; Java/Android changes need an APK
  rebuild.

## Round 77 — the three symbols from the auto-stub run, and `objc_opt_class`

The auto-stub run (log reached 6 GB because the session was started with
Logging = Verbose, which prints every HLE call) reached `UIApplicationMain`
(delegate `BiliAppDelegate`) and never crashed. Its whole run auto-stubbed
only three symbols; all three are now implemented:

- `$sSS10FoundationE36_unconditionallyBridgeFromObjectiveCySSSo8NSStringCSgFZ`
  (`String._unconditionallyBridgeFromObjectiveC(_: NSString?) -> String`):
  reads the HLE NSString (`read_nsstring`) and returns the 16-byte Swift
  String in x0/x1; nil (`NSString?`) yields the empty string.
- `$sSqMa` (`Optional<Wrapped>` metadata accessor, x0 = MetadataRequest,
  x1 = Wrapped metadata): returns an enum metadata whose size comes from the
  wrapped value's VWT. If the wrapped VWT advertises extra inhabitants
  (classes/ObjC refs, String/Array/Dictionary/Set and other spare-bit value
  types) the tag reuses one and the size is unchanged; otherwise one tag byte
  is appended (stride rounded up to the wrapped alignment). Unknown/nil
  wrapped metadata falls back to one word. The sugared stdlib accessors
  `$sSaMa` (Array), `$sSDMa` (Dictionary) and `$sShMa` (Set) now resolve to
  8-byte struct metadata. Metadata cache switched from `&'static str` keys to
  `String` keys so per-wrapped-type Optional metadata can be cached.
- `$ss18_DictionaryStorageC4copy8originalAByxq_Gs05__RawaB0C_tFZ`
  (`_DictionaryStorage.copy(original:)`): like `resize`, the guest's
  specialized copy caller re-inserts the original entries itself; the handler
  returns a fresh empty storage sized for `max(original capacity, count + 1)`
  with the original's hash seed.
- **`objc_opt_class` semantics fix** (the run's log tail revealed an infinite
  loop after `UIApplicationMain`): libobjc's fast path is `[obj class]`, so
  for a class (or metaclass) object it returns the object itself. HLE was
  delegating to `object_getClass`, returning the metaclass for class objects.
  A property-introspection loop (`class_copyPropertyList`,
  `class_getSuperclass`, stopping at `objc_opt_class([BFCPreferences class])`)
  therefore walked past `BFCPreferences` into `NSObject`, then nil, and spun
  forever (`class_getSuperclass(0)`, `class_copyPropertyList(0)`). The handler
  now returns class/metaclass pointers unchanged and keeps
  `object_getClass` returning the metaclass.
- Tests: String bridge from NSString (text + nil), dictionary storage copy
  (empty, seed/capacity preserved, bitmap clear, original untouched), Optional
  metadata accessor (16-byte payload -> 17/24 stride; fallback one word), and
  `objc_opt_class` on class/metaclass vs `object_getClass`.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt.

## Round 76 — `_DictionaryStorage.resize` and the storage capacity field

Stop: `missing:_$ss18_DictionaryStorageC6resize8original8capacity4moveAByxq_Gs05__RawaB0C_SiSbtFZ`
at `bili-universal+0x5132d34`, a specialized dictionary insert/ensureUnique.
Reading the surrounding code showed two things:

- The storage's `+0x18` is the **capacity** (maximum entries): the guest's
  insert path compares `count + 1` with `[storage + 0x18]` and resizes when
  it exceeds. Round 74's `allocate` left `+0x18 = 0`, so every insert after
  the first thought the table was full and called `resize(capacity: 1)`.
- The guest's specialized resize caller re-inserts the old entries into the
  returned storage itself (reading the old bitmap at +0x40 / scale at +0x20 /
  keys at +0x30 / values at +0x38, hashing with the new storage's seed at
  +0x28, then clearing the old table when `move` is set). `resize` therefore
  has to return an empty storage sized for the requested capacity, carrying
  over the original's hash seed.

Implemented:

- `new_swift_dictionary_storage(capacity, metatype, seed)`, shared by
  `allocate` and `resize`: count 0, capacity = 3/4 of the bucket count at
  +0x18, scale (u8) +0x20, hash seed +0x28, keys +0x30, values +0x38, zeroed
  inline bucket bitmap +0x40.
- `_DictionaryStorage.allocate(capacity:)` keeps seed 0;
  `_DictionaryStorage.resize(original:capacity:move:)` (x0 = original, x1 =
  capacity, x2 = move, x20 = Self metatype) preserves the original's seed.
- `build_swift_string_dictionary` (NSDictionary bridge and the empty
  dictionary singleton) now writes the same capacity field (3/4 of the bucket
  count) instead of 0.
- Tests: the allocate test checks the capacity field; a new resize test
  verifies the result is empty, wider, keeps the seed, has a clear bitmap, and
  leaves the original untouched.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt.

## Round 75 — Swift empty-collection singletons (`__swiftEmptyArrayStorage` etc.)

After Round 74 the app got past the dictionary-literal builder and then trapped
(SIGTRAP / `brk` at `bili-universal+0x5133db8`) while initializing a global
empty dictionary literal: the compiler passes `__swiftEmptyArrayStorage` for
the empty variadic, and the typed builder reads its count at +0x10. HLE had no
handling for the three stdlib data symbols, so they resolved to missing-symbol
host stubs (code): the builder read instruction bytes as a count and iterated
garbage keys until the duplicate-key trap fired.

- `swift::resolve_empty_singleton` builds and caches real objects for
  `__swiftEmptyArrayStorage` (array storage header: count 0 at +0x10, capacity
  0 at +0x18), `__swiftEmptyDictionarySingleton` (empty dictionary storage in
  the Swift 5.9 layout used by the bridge/allocate) and
  `__swiftEmptySetSingleton` (empty set storage with a zeroed bitmap). Their
  refcounts are pinned (immortal). The hook is consulted from
  `objc::resolve_dynamic_hle_variable`, so the data binds resolve to these
  objects, not to code stubs.
- Test: the three objects have count 0, repeated lookups return the cached
  address, unknown names fall through, and the dynamic-variable hook returns
  the array object for `__swiftEmptyArrayStorage`.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt.

## Round 74 — `_DictionaryStorage.allocate(capacity:)` and the Hasher `self` register

The next stop with auto-stub off was
`missing:_$ss18_DictionaryStorageC8allocate8capacityAByxq_GSi_tFZ` at
`bili-universal+0x26870` — a specialized dictionary-literal builder (source
count at +0x10, 1-byte `UInt8`-style keys and 8-byte object values) that
allocates a fresh storage and fills it through an inlined byte-key finder.

- **`_DictionaryStorage.allocate(capacity:)`**: class static method, capacity
  in x0 and the `Self` metatype in x20. Allocates the Swift 5.9 storage header
  the app's inlined lookups read (count +0x10, scale u8 +0x20, hash seed
  +0x28, keys +0x30, values +0x38, inline bucket bitmap +0x40), zero-filled,
  with the HLE Swift refcount entry (`arc_counts`). Scale is chosen so the
  table has at least four buckets and stays at or below 50% load. The element
  strides are not stored in the storage (guest code uses compile-time
  strides), so the keys/values backing arrays are generously sized: 64 bytes
  per bucket, 32 for capacities over 4096.
- **Hasher calling convention**: mutating methods of the 72-byte `Hasher`
  receive `self` indirectly in x20 (swiftself) and the argument in x0, not
  x0/x1 as HLE assumed. `s_hasher_combine` and `s_hasher_finalize` now use
  x20 when it is a writable hasher and keep the old form as a fallback. The
  app's inlined byte-key finder calls `Hasher.combine(UInt)` with x20=&hasher
  and x0=key; before this fix every hash came out 0.
- Tests: `allocate(capacity: 2)` header/bitmap/pointer layout, a guest-style
  byte-key insert + probe using the same hashing, and the x20 Hasher ABI
  matching the old x0 form.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 73 — `Dictionary._unconditionallyBridgeFromObjectiveC` (NSDictionary -> Swift.Dictionary)

The auto-stub-off run stopped on the first missing symbol of the
`-[AppStateManager init]` path:
`missing:_$sSD10FoundationE36_unconditionallyBridgeFromObjectiveCySDyxq_GSo12NSDictionaryCSgFZ`
at `bili-universal+0x503833c` — `ProcessInfo.processInfo.environment`
(`[String: String]`) built from the HLE `NSProcessInfo` environment dictionary.
Implemented:

- **Dictionary bridge**: reads the HLE `NSDictionary`, bridges `NSString`
  keys/values to Swift Strings and builds the native Swift 5.9
  `Dictionary<String, String>` storage the app's inlined `_NativeDictionary`
  lookups read — count at +0x10, scale (u8) at +0x20, hash seed at +0x28,
  keys at +0x30, values at +0x38, inline bucket bitmap at +0x40. The storage
  gets the HLE Swift object header/refcount (`arc_counts`) so
  `swift_bridgeObjectRetain` / `swift_bridgeObjectRelease_n` work; buckets
  are placed with HLE's SipHash (seed 0 stored in the table) and probed
  linearly like the stdlib. Only `String`/`String` is bridged; other type
  pairs get an empty dictionary and a one-time warning.
- **String hashing**: `Swift.String.hash(into:)`
  (`$sSS4hash4intoys6HasherVz_tF`) appends the UTF-8 bytes to the guest's
  72-byte `Hasher` using the stdlib `_TailBuffer` layout (a byte-wise
  generalization of the existing `combine(UInt)`); `Hasher.combine(bytes:)`
  (`$ss6HasherV7combine5bytesySW_tF`) does the same from a guest buffer.
  Also registered the Swift 5.9 manglings this app imports next to the older
  ones HLE already had: `$ss6HasherV8finalizeSiyF` and the four
  `$ss6HasherV8_combineyys…` overloads (UInt8/16/32/64), all sharing the
  72-byte state layout. The guest's out-of-line hashing and the bridge's
  bucket hash therefore agree (test).
- **String comparison**: `_stringCompareWithSmolCheck(_:_:expecting:)`
  (used by the inlined dictionary find and by String `==`): content
  comparison, expecting 0 = equal, 1 = less, 2 = greater.
- Tests: out-of-line `Hasher`/`String.hash(into:)` hash equals the bridge's
  bucket hash; a simulated lookup probes count/bitmap/key/value slots;
  nil source gives an empty dictionary; compare helper equality/less.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 72 — BiliBili 8.89.0 log: UIKit class hierarchy + missing-selector batch

First auto-stub run analyzed (`i2d64-log-20261230-014111.txt`): the app booted
to `UIApplicationMain` (delegate `BFCApplicationDelegate`), ran its frame loop
and received touches, then exited with guest status 0. Only 7 distinct symbols
were auto-stubbed and 26 selectors were missing; the structural finding was
that HLE-synthesized UIKit classes were all linked to `NSObject`
(`metal_vk::init` called `ensure_class(c, Some("NSObject"))`), so a guest
`UINavigationController` subclass could not inherit `-view`,
`-viewWillAppear:` or `-viewDidAppear:` from UIViewController. Those lookups
returned nil (absorbed by the null-pointer load recovery) and the UI never got
a usable view.

- **HLE class hierarchy**: `objc::builtin_superclass` maps the common UIKit
  classes (UIViewController -> UIResponder, UINavigationController ->
  UIViewController, UIButton/UITextField -> UIControl, UIView -> UIResponder,
  UIWindow/UIControl/UILabel/UIScrollView/... -> UIView, UITextView ->
  UIScrollView, gesture recognizers -> UIGestureRecognizer, *Layer -> CALayer,
  suffix fallbacks for *View/*ViewController/*GestureRecognizer). `metal_vk`
  init and `resolve_dynamic_hle_variable` both use it, and `ensure_class`
  upgrades a class first created with the generic NSObject link when it is
  later ensured with a specific superclass.
- **Missing selectors**: `-[UIApplication keyWindow]` (the key window made by
  the app or by UIApplicationMain's fallback); `-[NSObject isMemberOfClass:]`;
  `-methodForSelector:`/`+methodForSelector:` (one forwarding stub that
  re-enters objc_msgSend with the real `_cmd`); `-[NSString containsString:]`
  and `-stringByAddingPercentEscapesUsingEncoding:`; `-[NSProcessInfo
  environment]` (HOME/TMPDIR/PATH/USER/LOGNAME/LANG);
  `-[NSMutableArray enumerateObjectsUsingBlock:]` and
  `enumerateObjectsWithOptions:usingBlock:` (block(obj, idx, &stop));
  `NSMapTable`/`NSHashTable`/`NSPointerArray` (factory + set/get, add/remove,
  count, enumeration; storage reuses the dictionary/array fields, weakness is
  not modelled); `NSBlockOperation`/`NSOperation`/`NSOperationQueue` (block
  operations and `addOperation:`/`addOperationWithBlock:` are scheduled on the
  HLE main-queue drain); `CFRunLoopObserverCreateWithHandler` (inert observer
  carrying the block).
- **Auto-stub symbols**: `Swift.CommandLine.argc` / `unsafeArgv`;
  `String._bridgeToObjectiveC()` (allocates an HLE NSString);
  `DispatchQueue.WorkItemFlags.barrier` getter;
  `DispatchQueue.async(group:qos:flags:execute:)` (self x20, block x3, queued
  through dispatch_async; QoS/flags ignored).
- **Still missing from the run** (documented in LIMITATIONS.md): NSURLSession /
  NSURLSessionConfiguration (no Foundation/CFNetwork networking layer),
  `Dictionary._unconditionallyBridgeFromObjectiveC`, the
  `GTMSessionFetcherUserDefaultsFactory` class methods (the class is not in the
  binary's __objc_classlist), and the 207 loader "patch site out of 128MB
  range" warnings (TLS/counter/syscall patch sites; not reached by the app).
- Tests: UIKit hierarchy / inherited `-view` lookup, and a registration check
  covering the new selectors.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 71 — IPA import audit + Swift value-type/Dispatch overlay batch

One-symbol-per-crash was clearly not going to scale, so this round starts from
the actual IPA: `C:\Users\ccbkv\Downloads\BiliBiliMApp_8.89.0.v3.2.0.ipa`
(`Payload/BiliBiliMD.app/bili-universal`, 799,535,536 bytes, UUID
`5e046eac18f731e98de485858e7d1429`, the same __TEXT/__unwind_info layout as
every crash report). Its 7,223 undefined imports were compared with the HLE
symbol registry, the dynamic data families and the libc++ string families:
**4,217 imports are not covered by HLE** (2,602 of them Swift). The full
grouped list is committed as `docs/bilibili-8.89.0-missing-imports.txt` with a
summary in `docs/bilibili-8.89.0-missing-imports.md` (generated by
`target/audit_imports.py`).

- **Workflow**: the Android settings already have **Auto-stub unimplemented
  APIs** (`SettingsScreen.java` -> `auto_stub`). With it enabled, one run logs
  and counts every missing symbol actually called
  (`Environment::auto_stub_hits`) and the crash/watchdog report's "unimplemented
  symbols faked with return 0 (auto-stub)" section lists all of them; that is
  the dynamic hit list to implement from next, instead of one stop per run.
  The same report also names the first caller PC of each symbol.
- **Generic Swift type-metadata accessors**: `swift::family_resolve` now
  answers any unresolved `$s...VMa` / `$s...OMa` accessor through the composed
  loader family hook (`lib.rs::missing_symbol_family`). The handler reads the
  current dispatch symbol, parses the type mangling, looks up a layout table
  (Foundation.UUID 16/8, Foundation.Date 8/8, Foundation.Data 16/8, DispatchQoS
  16/8, DispatchTime 8/8, DispatchTimeInterval 9/8, DispatchQueue
  Attributes/SchedulerOptions/WorkItemFlags 8/8, AutoreleaseFrequency and
  QoSClass enums 1/1; unknown types fall back to a 16-byte/8-aligned POD box)
  and synthesizes metadata with a value witness table (kind = struct or enum).
  Class metadata accessors (`...CMa`, 23 imports) remain unresolved because
  Swift class metadata is an Objective-C class object.
- **Foundation.UUID**: `UUID.init()` (x8 result buffer, random 16 bytes),
  `UUID.uuidString` (uppercase 8-4-4-4-12 form), `UUID.==`.
- **Dispatch Swift overlay**: `DispatchQoS` static getters (background /
  utility / default / userInitiated / userInteractive / unspecified, 16-byte
  `{ qosClass: u8, relativePriority: Int }`), `QoSClass` case constructors and
  `qosClass` getter, `DispatchQueue.Attributes.concurrent` (rawValue 1<<1),
  `AutoreleaseFrequency.inherit`, `DispatchTime.now()` / `distantFuture` /
  `uptimeNanoseconds`, `DispatchQueue.main` / `global(qos:)` / `label`, and
  the Swift `DispatchQueue.init(label:qos:attributes:autoreleaseFrequency:
  target:)` overlay (creates an `OS_dispatch_queue` HLE object, records the
  label/target; QoS and attributes are not propagated to the single-queue
  scheduler).
- **String**: `String.hashValue` getter (stable FNV-1a over the UTF-8 bytes)
  and `String(format:_:)` / `String(format:arguments:)` (integer conversions
  d/i/u/x/X/o/c with length modifiers; the app passes `"%lx"` plus one CVarArg
  word; other conversions are copied verbatim).
- Fixed the format-specifier scanner to skip flags/width/precision and length
  modifiers before reading the conversion character (the first version stopped
  at the `l` of `%lx` and copied the specifier verbatim; the test now also
  covers `%d%%`, whose value 0x1a2b prints as 6699).
- Unit tests: metadata accessor family (struct metadata size/kind, enum kind,
  class accessor stays unresolved), UUID init/uuidString/equality, Dispatch
  value layouts, and String hash/format.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 70 — `objc_setHook_getClass`

After the shared_mutex fix the app ran through a batch of C++/Swift static
initializers and stopped at `missing:_objc_setHook_getClass` from
`InitFunc_2331` (vmaddr `0x117022eb0`, guest `0x157022eb0`). That initializer
checks the main image's Mach-O file type (`0x100000000 + 0xc` = MH_EXECUTE
after slide) and installs a wrapper hook (`sub_117022EF4`) that validates the
requested class-name bytes and chains to the previous hook via an
`outOldValue` slot in `__DATA`. `bili-universal` imports only this one hook
symbol (no `objc_setHook_getImageName`).

- Implemented `objc_setHook_getClass`: the hook pointer is stored in
  `ObjCState::get_class_hook` and the previous value is written through
  `outOldValue` when non-null.
- `s_objc_getClass` now consults the hook before synthesizing a class: for a
  name not already in the emulator's class table it calls the hook with the
  original name pointer and a fresh `Class *` out-cell (libobjc's ABI:
  `BOOL (const char *name, Class *outClass)`). A YES answer with a non-null
  Class is returned directly (so Swift runtime hooks can resolve Swift
  classes by unmangled name); a NO answer falls through to the existing
  `ensure_class` auto-create. Names already present in the table skip the
  hook, and the hook runs at most once per unknown name.
- Unit test `objc_setHook_getClass_installs_and_resolves_swift_names`: checks
  the returned previous hook (NULL, then the installed stub), a hook-resolved
  name (no synthetic class is created), the NO fallback, and chaining on a
  second install.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 69 — libc++ `std::shared_mutex` (`__shared_mutex_base`)

After the `getpwuid_r` fix the app reached a static initializer for a global
`std::shared_mutex` (`__shared_mutex_base` at vmaddr `0x120d51e08`, registered
with `__cxa_atexit`), stopping at `missing:__ZNSt3__119__shared_mutex_baseC1Ev`.
The same static-init block also calls `lock`/`unlock` (and other code calls
`lock_shared`/`unlock_shared`), so the whole method set is needed.

- Implemented `__shared_mutex_base` in `crates/i2d64-hle/src/pthread_native.rs`
  on top of the existing `Pthreads::rwlocks` host `pthread_rwlock_t` table,
  keyed by the guest object address: C1/C2 constructor (resets any stale
  entry for that address then creates the host rwlock), D1/D2 destroy,
  `lock`/`unlock` as writer lock/unlock, `lock_shared`/`unlock_shared` as
  reader lock/unlock, and `try_lock`/`try_lock_shared` returning a C++ bool
  (`set_ret_bool`) instead of a pthread error code. libc++'s
  `__shared_mutex_base` is non-virtual and every operation on it is one of
  these exported methods, so no guest code reads its internal
  mutex/condition_variable/state layout.
- Unit test `std_shared_mutex_behaves_like_a_readers_writer_lock`: fresh
  try-lock succeeds, two shared locks coexist and reject a writer, a writer
  rejects readers, and destroy drops the table entry.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 68 — getpwuid_r (`_getpwuid_r`)

After the CF allocator fix, the next stop was a C++ static initializer in a
statically linked library (nearest symbol misleading again): it calls
`getpwuid_r(geteuid(), &pw, buf, 0x400, &result)` and uses `pw.pw_name`
(falling back to a `snprintf` of the uid when the lookup fails).

- Implemented `getpwuid_r` in `crates/i2d64-hle/src/libc.rs`: fills the
  caller's 72-byte Darwin `struct passwd` (name, passwd, uid, gid, change,
  class, gecos, dir, shell, expire; Darwin has no `pw_fields` member) for the
  emulated "mobile" account, lays the strings (name, password, class, gecos,
  home = sandbox root, shell `/bin/sh`) out back to back in the caller's
  buffer and stores the pointer in `*result`. Unknown uid returns 0 with
  `*result = NULL`; a too-small string buffer reports ERANGE.
- Fixed the same account path for `getpwuid`/`getpwnam`: the uid comparison
  used the *host* `libc::getuid()` instead of the emulated uid, so
  `getpwuid(geteuid())` could never match; the shared `DarwinPasswd` record
  and the comparison now use `GUEST_UID`/`GUEST_GID` (501), consistent with
  `getuid`/`geteuid`/`getgid`/`getegid`.
- Unit test `passwd_tests`: verifies every `struct passwd` field and string
  pointer, the unknown-uid NULL result, and the ERANGE path.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 67 — CFAllocatorGetDefault/Create + CFDictionaryApplyFunction

After the statfs fix the app moved on into YYKit's `-[YYKVStorage _dbOpen]`
(reached from `-[YYDiskCache initWithPath:inlineThreshold:]`), which calls
`CFAllocatorGetDefault()` before `CFDictionaryCreateMutable(...)` to build its
sqlite statement cache, and stopped at `missing:_CFAllocatorGetDefault`.

- Implemented `CFAllocatorGetDefault` and `CFAllocatorCreate` in
  `crates/i2d64-hle/src/foundation.rs`: both return NULL
  (`kCFAllocatorDefault`). The HLE CF constructors never route storage
  through an allocator, and the one `CFAllocatorCreate` caller in
  bili-universal (the CoreText font path `sub_10C1B70CC`) only passes the
  new allocator to `CFDataCreateWithBytesNoCopy` as a bytes-deallocator and
  guards its `CFRelease` with a NULL check, so NULL is a safe answer.
- Implemented `CFDictionaryApplyFunction`: walks the HLE dictionary and calls
  the guest applier with a fresh CFString (NSString) key, the value pointer
  and the info pointer in x0/x1/x2. YYKVStorage's `_dbClose` uses it to
  finalize every cached `sqlite3_stmt`.
- Registered the CF container callback tables imported by bili-universal
  (`_kCFTypeDictionaryKeyCallBacks`, `_kCFTypeDictionaryValueCallBacks`,
  `_kCFCopyStringDictionaryKeyCallBacks`, `_kCFTypeArrayCallBacks`,
  `_kCFTypeSetCallBacks`) as zeroed guest tables: `_dbOpen` copies a whole
  48-byte table with `ldp q0, q1, [x8]`, and an unregistered data symbol
  would have resolved to a missing-symbol host-stub page instead of table
  memory (the HLE containers ignore the callbacks themselves).
- Unit test `cf_allocator_defaults_and_dictionary_apply_function`: the two
  allocator entry points return 0, and an applier registered as a host stub
  receives the stored value and the info pointer when
  `CFDictionaryApplyFunction` walks a dictionary.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 66 — statfs/fstatfs/getmntinfo (`_fstatfs`)

After the malloc-zone fix BiliBili's SQLite layer progressed into
`unixOpen` and stopped at `missing:_fstatfs`. SQLite calls
`fstatfs(fd, &statfs)` right after `open()` and compares `f_fstypename` with
`"msdos"`/`"exfat"` (filesystems whose `fcntl` locking SQLite works around);
the other fields feed free-space checks.

- Implemented `fstatfs`, `statfs` and `getmntinfo` in
  `crates/i2d64-hle/src/libc.rs` with a 2168-byte 64-bit Darwin
  `struct statfs`: a single local APFS-like volume (`f_bsize`/`f_iosize`
  4096, `f_fstypename` "apfs", `f_mntonname` "/", `f_mntfromname`
  "/dev/disk0s1s1", `f_flags` MNT_LOCAL, `f_owner` the emulated uid 501,
  64 GiB total / 32 GiB free). `fstatfs` checks the guest fd map and then
  the host descriptor (EBADF for unknown/closed fds); `statfs` checks the
  sandbox path exists (ENOENT otherwise); `getmntinfo` returns one volume
  through a guest allocation. A missing `f_fstypename` match is what SQLite
  needs to take its normal locking path.
- Also registered `pwrite` (host `pwrite` on the mapped descriptor, the
  twin of the existing `pread`): the same binary imports it and it was not
  implemented.
- Unit test `statfs_tests`: `fstatfs` on an opened host file reports
  `f_fstypename` "apfs", MNT_LOCAL and the block counts; an unmapped fd
  returns -1/EBADF; `statfs` on a host path succeeds; `getmntinfo` returns
  one entry with the same volume.
- Fixed the `f_mntfromname` initializer of that first version: the byte
  literal was 14 characters while the slice was 15 (`copy_from_slice`
  panic reported by the test run); the string now carries its NUL
  terminator explicitly.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and rustfmt on the new code.

## Round 65 — Darwin malloc zone API (`_malloc_default_zone`)

After the round-64 semaphore fix the YYDiskCache boot path completes
(`dispatch_semaphore_wait` -> 0, `dispatch_semaphore_signal`), and BiliBili
then stops at `Unimplemented symbol missing:_malloc_default_zone`.

- The caller is the app's SQLite memory layer (`sub_10C721280..sub_10C7213AC`
  in bili-universal): after `sysctlbyname("hw.ncpu")` reports >= 2 CPUs it
  selects `malloc_default_zone()` (else `malloc_create_zone` +
  `malloc_set_zone_name("Sqlite_Heap")`). SQLite calls
  `malloc_zone_malloc/free/realloc` and reads `zone->size` directly through
  the struct. OOMDetector, also linked into bili-universal, creates an
  `OOMDetector` zone, installs `malloc_logger`, calls `malloc_get_all_zones` /
  `malloc_zone_statistics`, and hooks `malloc_zones[1]->free`/`realloc`.
- **Implementation** (`crates/i2d64-hle/src/libc.rs`): a synthesized 64-bit
  `malloc_zone_t` (0xc8 bytes) whose slots (`size`, `malloc`, `calloc`,
  `valloc`, `free`, `realloc`, `destroy`, `batch_malloc`, `batch_free`,
  `memalign`, `free_definite_size`, `pressure_relief`, `claimed_address`,
  `try_free_default`) point at private HLE host stubs (`i2d64_malloc_zone_*`)
  sharing the exported-function handlers. Implemented `malloc_default_zone`,
  `malloc_create_zone`, `malloc_set_zone_name`, `malloc_get_zone_name`,
  `malloc_destroy_zone`, `malloc_zone_malloc/calloc/valloc/realloc/free/
  memalign/size/destroy/batch_malloc/batch_free/free_definite_size/
  pressure_relief/claimed_address/try_free_default`, `malloc_zone_statistics`
  (allocation count + live bytes), `malloc_get_all_zones` (returns the
  emulator zone-array), `malloc_printf`, `malloc_zone_from_ptr`, and
  `NSZoneFromPointer` (returns the default zone). The zone list starts with
  `[DefaultMallocZone, DefaultPurgeableMallocZone]` and grows when apps call
  `malloc_create_zone`. `malloc_zones` (pointer to the array) and
  `malloc_logger` (writable function-pointer cell, never invoked by the
  emulated allocator) are registered as HLE data variables. Zones are built
  lazily on the first zone call because their function slots are host stubs
  and the trampoline pool is mapped later, while the first image loads.
- **Unit tests** in `heap_stats_tests`: the synthesized struct's slots are
  called through `call_guest_function` with the Darwin ABI
  (`zone->malloc(zone, 48)`, `zone->size(zone, ptr)`, `zone->free(zone, ptr)`),
  and a created zone shows up in the `malloc_zones` variable,
  `malloc_get_all_zones` and `malloc_zone_statistics`.
- Verified with `cargo check -p i2d64-hle --tests --target
  x86_64-unknown-linux-gnu --offline` and a rustfmt check of the new code.

## Round 64 — main-thread GCD waits drain queued blocks; blocked-wait breadcrumbs

BiliBili 8.89.0 with the BiliBiliMD tweaks stopped hitting unimplemented Swift
symbols, but then stalled before the first frame; the Android watchdog
reported "Boot timed out after 60 seconds without guest activity or a visible
frame". The last completed HLE call was `dispatch_once` from `bili-universal`,
with no further HLE calls from any thread.

- **Main-thread waits pump the main queue**
  (`crates/i2d64-hle/src/dispatch_pthread.rs`): every `dispatch_async` in this
  runtime is funneled through `main_queue_tasks` and otherwise only drained on
  a frame tick (R59's per-queue worker threads were reverted in R60 for
  frame-time cost in Minecraft). App start-up that dispatches background work
  and then blocks waiting for it - a pattern that runs inside
  `application:didFinishLaunchingWithOptions:` before the interactive loop
  starts - therefore deadlocked. The main guest thread now drains one queued
  block at a time while blocked in `dispatch_semaphore_wait`,
  `dispatch_group_wait`, POSIX `sem_wait`/`sem_timedwait`, `pthread_join`, and
  while another thread owns a `dispatch_once` / `__cxa_guard_acquire` or
  libc++ `call_once` initializer. Non-main waits keep the original blocking
  path; main-thread waits are sliced at 1 ms so work enqueued by a worker
  during the wait is picked up, and each wake-up retries the wait before
  blocking again. `pthread_cond_wait`/`pthread_mutex_lock` still wait without
  draining (the waiting thread may hold the mutex the queued block needs).
- **Blocked-call breadcrumb**: the first round-64 attempt still timed out, now
  from a later `bili-universal` site whose last completed HLE call was
  `objc_unsafeClaimAutoreleasedReturnValue`; the next report named the wait as
  `<blocked> dispatch_semaphore_wait` with one drained block, so the signal
  is not coming from a queued main-queue block. A blocked HLE call never
  produces a normal recent-calls entry, so every guest thread that parks in a
  blocking wait now records itself (`i2d64_log::blocked_wait_enter/leave`) and
  the recent-calls list gains trailing `<blocked> [tid N] name (pc 0x..)
  (N ms, M queued block(s) drained)` entries - main thread first, then workers,
  each with its own drained-block count. Covered waits: the dispatch/POSIX
  latch waits, `pthread_join`, `pthread_cond_wait` /
  `std::condition_variable::wait`, `pthread_mutex_lock` /
  `std::mutex::lock`, `pthread_rwlock_*`, `semaphore_wait`, `mach_msg(receive)`
  and the once/guard initializer waits. `mach_msg` receive loops also drain
  queued main-queue blocks while waiting. A bug where an empty traced-call ring
  plus a blocked wait suppressed the always-on fast ring (the report showed
  only `<blocked>`) is fixed: the rich list is only enriched when it has
  entries, so the report falls back to the fast ring as before.
- **Unit tests**: the blocked breadcrumb keeps a nested-wait stack and reports
  the main thread plus a worker thread.
- **Third report**: the main thread is parked in `dispatch_semaphore_wait` at
  `bili-universal` pc 0x1561fbd60; during that wait the pump drained exactly
  one queued block and the semaphore still never fired, and no other guest
  thread sits in an instrumented HLE wait. The signal source is therefore
  outside the main queue and outside the instrumented waits. Blocking host
  calls now record the same per-thread breadcrumbs: network
  `connect`/`bind`/`listen`/`accept`/`shutdown`/`getsockname`/`getpeername`/
  `sendto`/`recvfrom`/`sendmsg`/`recvmsg`/`get`/`setsockopt`/`getaddrinfo`
  (`crates/i2d64-hle/src/network.rs`), `sleep`/`usleep`/`nanosleep`, `select`,
  `poll` (`crates/i2d64-hle/src/libc.rs`) and `kevent`
  (`crates/i2d64-hle/src/kqueue.rs`). `select` and `poll` now also release the
  emulator-wide environment lock while the host call blocks: they used to hold
  it for the whole wait, freezing every other guest thread (and every
  dispatching HLE call) for the duration.
- **Fourth report**: still only the main thread is reported (parked in
  `dispatch_semaphore_wait`, one queued block drained, semaphore never
  signalled), and no worker shows up in any instrumented wait - so the
  signaller is either a thread blocked in a host call that held the environment
  lock (`read`/`write`, `NSThread sleepForTimeInterval:`), a guest-side spin,
  or an event source that never runs. Changes:
  - `read`/`write` (`s_read`/`s_write`) now release the environment lock around
    the host call and record `<blocked> read`/`write`; `NSThread
    sleepForTimeInterval:` does the same (it used to sleep up to 60 s holding
    the emulator-wide lock).
  - `i2d64_log` keeps the most recent completed HLE call per guest thread
    (`<thread> [tid N] last HLE call name (pc 0x..)`, main thread omitted), so
    a watchdog report shows whether any worker thread ever ran and what it did
    last, even if it is now spinning in guest code or blocked outside an
    instrumented wait.
- **Root cause of the boot hang found**: `dispatch_semaphore_create(long value)`
  takes its count in x0, but HLE read x1. Disassembling the local
  bili-universal 8.89.0 binary at the stall pc (0x1561fbd5c in guest space =
  `-[YYDiskCache initWithPath:inlineThreshold:]`, YYKit) shows the
  `_YYDiskCacheInitGlobal` dispatch_once block calling
  `dispatch_semaphore_create(1)` with x1 still zero - the HLE `dispatch_once`
  invokes the block with a fresh register set - so the global-instance lock was
  created with count 0 and the following `dispatch_semaphore_wait` in
  `_YYDiskCacheGetGlobal` hung forever. The count is now read from x0; the
  unit test that encoded the wrong ABI (`regs.x[1] = 1`) is fixed and a
  regression test reads the count from x0. `dispatch_after`/`dispatch_after_f`
  also read `when` (x0) as the queue instead of x1; corrected (the queue is not
  used for routing yet, so this was harmless).
- **Unit tests**: a queued block whose entry is the `dispatch_semaphore_signal`
  HLE stub is drained inside the wait and releases it; a pumped wait still
  honours its deadline.

## Round 63 — Swift String values and `StringProtocol.components(separatedBy:)`

BiliBili 8.89.0 with the BiliBiliMD/ElleKit tweaks crashed on start-up with
`Unimplemented symbol missing:_$sSy10FoundationE10components11separatedBy...`
called from `ellekit.print`. The auto-stub returned 0 for the `[String]` result
and the next array access faulted. The entry point is now answered by HLE
(`crates/i2d64-hle/src/swift.rs`).

- **Swift generic ABI**: `components<A: StringProtocol>(separatedBy:)` takes
  `&separatedBy` in x0, then the implicit generic arguments (`Self` and `A`
  metadata, then their `StringProtocol` witness tables), and finally the
  indirect `self` in x20 - the Swift self register - because an indirect
  self parameter is passed as the context, not as x0. The `[String]` result is
  a single direct pointer in x0. The crash report's register dump shows
  exactly that shape (x20 = stack address, x1 = x2, x3 = x4).
- **Swift `String`/`Array` layouts**: small strings, immortal tail-allocated
  strings (literals), native tail-allocated strings and NSString-bridged
  strings are decoded. Splitting keeps empty components like
  `NSString.componentsSeparatedByString:` and the Foundation overlay; an empty
  separator yields the receiver as one component. Results use the small or
  immortal tail-allocated String form and a native
  `_ContiguousArrayStorage<String>` (count at +16, `(capacity << 1)` at +24,
  elements at +32), so the app's inlined `Array` code reads them natively.
- **Unit tests** cover both String forms, splitting edge cases, the x20 self
  register, allocation failure fallbacks and symbol registration.
- **`CustomStringConvertible.description` dispatch thunk**
  (`_$ss23CustomStringConvertibleP11descriptionSSvgTj`): the next symbol
  `ellekit.print` reaches, from `String(line)` on the `#line` Int. A `...Tj`
  symbol is a witness-method function: `Self` metadata in x0, the witness
  table in x1, indirect `self` in x20, and the 16-byte `String` result in
  x0/x1. The thunk dispatches for real when the witness table and its
  implementation live in a loaded guest image; for stdlib conformances the
  table is a missing-data-symbol trampoline and the implementation is in
  libswiftCore, so the HLE synthesizes the description for the stdlib
  primitives (fixed-width integers, `Bool`, `Float`, `Double`, `String`) and
  returns a valid empty string for anything else, logging once.
- **`String.append(_ other: String)`** (`_$sSS6appendyySSF`): the next step,
  the interpolation that builds `":\(String(line))"` in `ellekit.print`. The
  mutating `self` is a pointer in x20 and the concrete 16-byte argument is
  passed in x0/x1 (the crash registers hold the `"21"` words the previous
  dispatch thunk returned). The HLE decodes both values, concatenates them
  and writes a fresh small or immortal String value back into `self`.
- **`String.Encoding` metadata accessor** (`_$sSS10FoundationE8EncodingVMa`,
  now reached from `ellekit.tprint` via `.utf8`): the accessor is a metadata
  function - `MetadataRequest` in x0, `MetadataResponse { metadata, state }`
  in x0/x1 with state 0 (`Complete`). HLE now builds (and caches) the
  metadata for the resilient 8-byte `rawValue: UInt` POD struct, including a
  value witness table whose eight witness functions are guest-callable
  trampolines back into the emulator (`i2d64_swift_vwt_*`) and whose
  size/stride/flags live at the ABI-frozen offsets. This lets the guest size
  the value, copy it, and pass it indirectly.
- **`String.init(describing:)`** (`_$sSS10describingSSx_tclufC`, the next
  crash, from `tprint`'s `else` branch with `item: Any`): x0 points at the
  generic `Subject` value and x1 carries the `Subject` metadata (the
  constructor's thin `String.Type` self follows and is ignored); the result
  is a direct 16-byte String in x0/x1. For `Any` the 32-byte existential
  container is opened (value buffer, dynamic metadata at +24) and the value
  is formatted with the same primitive description table as the
  `CustomStringConvertible.description` thunk; unknown types return an empty
  String and log once.
- **`swift_setDeallocating`** (`_swift_setDeallocating`): the stack-promoted
  `_ContiguousArrayStorage<Any>` created by `swift_initStackObject` inside
  `ellekit.print` reached its inline deallocation sequence. The emulator now
  performs the runtime operation: clear the strong-extra count and set the
  `IsDeiniting` bit in the 64-bit inline refcount word (immortal and
  side-table objects untouched). `swift_initStackObject` and
  `swift_initStaticObject` also now write the object header the runtime
  defines (metadata, then `RefCountBits(0, 2)` for stack objects and the
  immortal bits for static objects) instead of only recording arc-table
  bookkeeping.
- **`swift_arrayDestroy`** (`_swift_arrayDestroy`, the next call from
  `print+0x18c`): after `swift_setDeallocating` the compiler destroys the one
  `Any` element of the stack-promoted array literal. The handler follows
  `Array.cpp`: validate the element metadata, read its value witness table
  (POD flag at +0x50, stride at +0x48, `destroy` at +0x08) and call the
  `destroy` witness per element. `Any`'s metadata is a missing-symbol
  trampoline here, so that element is skipped with a one-time log - the same
  leak-instead-of-corruption trade the no-op retain/release already imply.

## Round 62 — compact-unwind frame fix and unwind diagnostics

Crash logs from Angry Birds Star Wars II showed the guest C++ exception
(`util::JSON::ParseError`) contained with "no registered unwind entry
covers" - the compact-unwind synthesis from earlier rounds contributed
zero entries (the global FDE count stayed at the `__eh_frame` three).

- **Frameless compact-unwind CFI was wrong.** The CFA was emitted as
  `sp + stackSize - 8*saved` instead of `sp + stackSize` (upstream
  CompactUnwinder_arm64: the first saved pair sits exactly at
  `sp + stackSize`). Every frameless function with saved registers
  restored the wrong caller SP, so a throw could not be unwound through
  it. Offsets are now `2k + j` from the CFA; the unit test pins the
  upstream byte sequence.
- **No more silent early returns** in `register_compact_unwind`: the
  bounds check, a missing host EH runtime, a missing `__register_frame`,
  and "decodable but no FDE" each write a log line. An image without a
  `__TEXT,__unwind_info` section logs that too.

Known open issue (not changed here): `pthread_create` returns success
without running the start routine (worker threads are not executed by
design since the R59 regressions). Unity's crash in Angry Birds
Reloaded follows a `pthread_create` call directly; the worker-thread
model is the next thing to address, separately and with a device check.

## Round 61 — fastest run and load

## Performance — bare (lock-free) dispatch for the whole hot HLE set

- Game-rate profiler data (`hletime`) shows Bedrock spending its frame
  budget inside HLE dispatch: `std::string` ops 43-56 k/s, shared_ptr
  refcounts 41 k/s, operator new/delete and libm math tens of k/s more.
  Each call took the environment lock (dispatch, not the work).
- **darwin_math**: every math handler (scalar f64/f32, `ldexp`/`modf`,
  `__sincos_stret`, `__exp10`) is now registered as a bare pair - the
  bare function runs without the env lock, the locked twin remains the
  fallback. `__udivti3` stays locked (it reports division by zero).
- **dispatch_pthread**: 54 C++ runtime handlers (the full `std::string`
  family, `__shared_weak_count` add/lock, operator new/delete including
  aligned/nothrow, 85 mangled symbols) moved to bare registration with
  body-preserving twins (`fn b_x(regs)` core + `s_x(_env, regs)` wrapper).
  Tests calling the old signatures are unchanged.
- `strcmp`/`strncmp` deliberately NOT converted: their mapped-region
  bounds check needs `Environment`; a flat range check would allow a
  segfault on unterminated input.

## Load time — parallel shader prewarm restored (startup-only)

- The serial prewarm walk re-validates every cached program on one
  thread at every launch (seconds of wall time on big caches). It now
  uses one worker thread per CPU core, each with its own shared EGL
  context (the R59 worker-GL code, unchanged). Workers join before
  prewarm returns and never run during gameplay; conservative memory
  mode keeps single-threaded prewarm; any worker that fails to create
  a context exits and the rest drain the queue.

## Compact unwind hardening

- `__unwind_info` sections with version 0 (old ld64) are now parsed,
  not just version 1. Every scanned section logs a synthesis summary -
  including zero-entry results - so crash logs always show whether the
  section was engaged (synthesized/skipped counts per image).

## Round 60 — revert risky Round 59 machinery; real fix: compact-unwind FDE synthesis

Round 59 shipped four big changes at once and two of them regressed real
devices (Minecraft 1.17.0 and 0.10.4: dead touch input and much lower
frame rates). Per review, everything risky is reverted here and replaced
with minimal, proven-safe implementations.

Reverted to the pre-59 proven behavior:

- GCD queue routing and its per-queue worker threads: every queued block
  drains on the main frame tick again. Worker threads plus the shared
  guest env lock cost more frame time than they saved and disturbed
  input timing.
- The TouchHLE-style scale/custom-resolution rework: `render_scale` is
  again a framebuffer multiplier (0.5x / 1x / 2x / 3x, default 1x) with
  the old drawable sizing and the old pref key/semantics. The per-game
  override now writes the same int index the global reader expects -
  the old Float/Int mismatch under one key threw ClassCastException.
- Parallel shader prewarm on shared worker EGL contexts: prewarm is
  serial on the main context again.

Kept from Round 59 (narrow, verified-safe fixes):

- `__eh_frame` walk: interior zero words are padding, only short tails
  are malformed (walks now complete instead of aborting early).
- OSAtomic compare-and-swap as a real atomic compare-exchange.
- dlsym diagnostics (auto-stubged symbol names in the log).
- The log keep-file behavior, the VRAM cache-cap setting, the hidden
  0.9 s precompile window, and shader `.src` persistence.

Real fix (the actual root cause behind the contained throws):

- ld64 covers most arm64 functions only through compact-unwind entries
  in `__TEXT,__unwind_info`, emitting real DWARF FDEs in `__eh_frame`
  just for functions with exception tables. The host unwinder never
  sees the compact entries, so a throw from such a function (the JSON
  ParseError class in Angry Birds Star Wars II) had no unwind info and
  the guard contained it. The loader now parses the section (Apple's
  two-level big-endian layout) and synthesizes a standard DWARF FDE for
  every decodable FRAME/FRAMELESS entry, registering each one through
  the proven per-FDE route. The CFI rules mirror Apple's own compact
  unwinder (LLVM libunwind CompactUnwinder_arm64); DWARF-mode entries
  are skipped because their real FDEs are already registered. Bonus:
  crash backtraces gain real frame info for compact-only functions.

## Round 59 — FDE seam fix, GCD worker queues, TouchHLE-style scale, VRAM mode, shader precompile

R59 takes the user's crash/stall logs (Angry Birds Star Wars II, Angry Birds Rio) and checklist and fixes the causes rather than the symptoms:

- **`__eh_frame` walk stops treating zero words as terminators (the ABSW2 fix).** Mach-O `__TEXT,__eh_frame` is ld64's concatenation of per-object subsections with zero words at alignment seams; the walker died at the first seam and registered only the first .o's CIE+3 FDEs ("3 FDEs registered"), so the game's own `JSON::ParseError` throw had no landing pad and hit containment. Zero words are now skipped as padding (with a regression test for interior padding), only a sub-4-byte tail counts as malformed, and covered throws reach their real `catch` handlers again. This is also the likely "stuck at splash" class for games whose loading worker died on a contained throw.
- **GCD: `dispatch_async` finally honours its queue argument (the FNAF/Geometry Dash stall fix).** Every queued block previously drained on the main queue regardless of target, so a game that dispatched loading work to a background queue and waited for it deadlocked at the splash screen (0 fps / 0 draws), and one whose loop kept running spun on it (thousands of fps, no progress). Background queues (global / custom, resolved through `dispatch_set_target_queue` chains) now run their blocks on real worker threads - one serial worker per custom queue, one per block for the concurrent global queue - while main-targeted queues keep draining on the frame tick. `dispatch_async_f`/`dispatch_after` route the same way.
- **ABR startup crash breadcrumbs:** `OSAtomicCompareAndSwap32/64` are true atomic compare-exchanges now (the old read-then-write let two worker threads both win an init-once race), and `dlsym` logs the symbol name for auto-stubbed/unresolved lookups so the next ABR log identifies the crashing call chain.
- **Verbose logging is really verbose now:** re-applying settings used to pass `log_file: None` and tear down the save-log file a session had open - toggling Verbose mid-run stopped all file logging. `i2d64_log::init` now treats `None` as "keep the open file".
- **Scale hack works like TouchHLE's:** "Resolution scale" is now the absolute screen scale the game sees (Auto = the device's real scale) - `UIScreen.scale`, the points grid and the EAGL/Metal drawables all agree, so games that size framebuffers as `bounds * scale` follow the setting instead of ignoring it (or requesting absurd 6x-size drawables that got rejected). Custom typed W×H resolution is wired end-to-end for the first time: the typed pixels are exactly the drawable and the guest's points grid is `pixels / scale`, so layout, rendering and touch mapping stay consistent. Per-game overrides use the same scheme.
- **New setting: VRAM usage mode** (Settings → GRAPHICS) - "Aggressive" (default) keeps shader/driver caches large and precompiles on all cores; "Conservative" caps binary sizes, trims the on-disk cache to a 64 MB budget and precompiles serially - safer on low-memory devices, slower.
- **Shader precompile before gameplay:** the persistent program cache now stores each program's link inputs (`.src`) next to its driver binary, and the launch-time prewarm fully recompiles stale/missing binaries from those sources instead of only validating - so a driver update no longer dumps compilation back into mid-game loading. Prewarm distributes the work over one worker thread per CPU core (shared EGL contexts; conservative mode stays single-threaded). The precompile window shows for at least 0.9 s whenever real compile work exists and stays hidden when everything is already precompiled.

## Round 58 — guest abort() policy (contributed by KlugKlugTG)

- `Settings::ignore_guest_abort` (Settings → EXECUTION → "Ignore guest abort()"):
  a guest `abort()` or `raise(SIGABRT)` is logged and returned from instead of
  ending the session, so a third-party SDK's startup check no longer closes a
  game that is otherwise playable. Bounded by `ABORT_RETURN_LIMIT` (8 per run)
  because `abort()` is `noreturn` — the caller resumes in a state it considers
  impossible, and the run is stopped with a report once the budget is spent
  (originally reported with Bad Piggies). Off by default, so nothing changes
  unless the player opts in. Adopted from KlugKlugTG's commit `2d3b17a` and
  merged onto the current 13-argument settings pipeline and settings UI; the
  session's abort diagnostics (frame walk + argument dumps) are preserved and
  run before the ignore/report decision.

## Round 57 — Minecraft mid-game crashes and freezes: dead-initializer recovery + throw-site coverage guard

R57 tackles the user report "games like minecraft 1.17.0 or 0.10.4 crash mid gameplay or just like freeze or get stucked" - two concrete mechanisms, both fixed with tests:

- **call_once dead-initializer freeze (the "stuck" class).** A guest-thread signal death longjmps past Rust destructors (the signal path force-unlocks manually, proving Drop never runs), so `s_cpp_call_once`'s `ResetOnUnwind` never clears the once flag: the flag stays PENDING and every later `call_once` waiter 1ms-sleep-spins for the rest of the session - a self-reentrant initializer hits the same trap. Waiters now bound their wait (15s), steal the abandoned flag (`compare_exchange(PENDING, UNSET)`), and initialize themselves, with a loud warning. `claim_once_flag` extracted as pure logic with 5 unit tests (steal-after-death, complete, unset-claim, live-initializer-finishes, corrupt state).
- **Throw-site coverage guard (the mid-game crash class).** Registration now decodes every FDE's pc range (mini `decodeFDE` mirroring libunwind's `getEncodedP`: CIE `zPLR` augmentation, pcrel/absptr/uleb/sdata forms, bounds-checked) into a coverage table. `__cxa_throw`/`__cxa_rethrow` contain a throw whose pc no registered entry covers - previously the unwinder took an invented landing pad (the ABSW2 garbage-jump class) or the host aborted. Containment reports the full registration summary ("N FDEs registered, M with decoded pc ranges, register_frame=found/MISSING") so the next log pinpoints the failure mode. The check stays permissive when any range is undecodable, so it can never kill a throw that would have unwound correctly.
- **Audit clears SharedControlBlock:** `fetch_sub(1, AcqRel) == 0 -> destroy` is libc++'s `__shared_owners_` extra-owner convention (starts at 0 for one owner) - correct as-is, untouched.
- **heap_insert live-ptr re-insert** tracks a signed delta: shrink re-inserts no longer drift `HEAP_BYTES` upward forever.
- Env rebuild recipe restored and extended after the branch-switch reset: `# 2b` p256 tree (25 crates; group 0.13.0 fetched by release SHA since upstream skipped its tag; generic-array pinned 0.14.4 with the zeroize feature/impl backport + build.rs stub), `# 2c` flate2/crc32fast/zlib-rs, config writer dedupes by package name.

## Round 56 — throw containment + always-on crash breadcrumbs

- **Throw forwarding is now gated on real registration**: before
  tail-forwarding a guest `__cxa_throw`/`__cxa_rethrow`, the dispatcher
  verifies that guest unwind info actually made it into the host
  unwinder (registration API found AND at least one FDE registered).
  Forwarding without registration lets the unwinder run out of frames
  and `std::terminate()` aborts the WHOLE process - for an exception the
  game CATCHES (Minecraft's `web::http::http_exception` in worker
  threads) that would kill the session where the old behavior merely
  lost one worker. Unforwardable throws are contained at the guest
  thread level (worker ends cleanly; main thread stops with a report)
  and the report points at the "eh frame registration" section.
- **Registration symbol search widened**: after the same-library pairing
  (throw + `__unw_add_dynamic_fde`/`__register_frame` from one
  unwinder instance), the default namespace is searched too (some
  builds hide the IPI `__unw_add_dynamic_fde` but export the GCC-compat
  `__register_frame`; per-FDE semantics identical).
- **Always-on lock-free call breadcrumbs**: every HLE dispatch now
  records `symbol (pc) -> ret [tid]` into a 64-entry atomic ring (no
  lock, no alloc). The ABR null-deref crash previously shipped with
  "LAST HLE CALLS: (none)" and no way to name a suspect; the crash
  screen and crash report now fall back to these breadcrumbs whenever
  the rich trace ring is empty.
- Build env hardened (offline vendoring recipe): generic-array 0.14.4
  gets its missing `zeroize` feature + impl backported (0.14.5's), the
  monorepo-relative `path =` dep keys are stripped so [patch] routing
  works, and flate2/crc32fast/zlib-rs vendoring is part of the recipe.

## Round 55 — real per-FDE EH registration (ABSW2/ABR crash fix) + lock-free malloc family

- **C++ throw catch fix (Angry Birds Star Wars II "ParseError" SIGILL,
  ABR/MC worker SIGILL/SIGSEGV after throws)**: `register_eh_frame` now
  walks the `__TEXT,__eh_frame` section itself (bounds-checked,
  64-bit-length aware) and registers **each FDE entry individually**.
  LLVM libunwind's `__register_frame` is `__unw_add_dynamic_fde` = ONE
  FDE per call (the JIT API); the old whole-section call registered at
  most one bogus entry, so a covering FDE was never found and the
  personality read garbage (LSDA from a heap pointer) and landed the
  throw on a heap address (SIGILL executing data). CIE entries (id word
  0) are skipped; each FDE's backward CIE pointer must resolve inside
  the section.
- **Same-unwinder symbol pairing**: `host_eh` now picks the runtime
  library by `__cxa_throw` and takes `__unw_add_dynamic_fde` /
  `__register_frame` from that SAME library, so registrations land in
  the cache the throw actually reads (processes can hold several
  unwinder copies: our Rust-linked one, libc++_shared's, ...).
  Falls back to `__register_frame` with identical one-FDE semantics.
- **EH registration visible in crash reports**: every image logs its
  per-FDE registration outcome ("N FDEs registered, M skipped,
  coverage") into a new "eh frame registration" crash-report section -
  the ground truth for whether guest unwinding was wired up.
- **Performance - malloc family is bare dispatch now** (`malloc`,
  `calloc`, `realloc`, `reallocf`, `free`, `memalign`,
  `aligned_alloc`, `posix_memalign`, `valloc`, `malloc_size`,
  `mallopt`): no environment lock on the single hottest
  cross-thread path in world generation and loading. Tracking moved to
  a process-global lock-free heap-size table (open addressing, 1M live
  blocks, atomic counters); `malloc_size`/`mstats` read it directly.
  `valloc`/`reallocf` now track their blocks like the rest of the
  family (Darwin `malloc_size` compat).
- Terminator swap / mprotect registration fallback deleted: the
  per-FDE walk is bounds-checked and needs no terminator.

# Changelog

## Round 54 — correct C++ unwinding in place + lock-free hot dispatch

- `__eh_frame` registration is now IN-PLACE (`__register_frame` on the live
  section, with a temporary terminator only when the section is unterminated,
  protected bytes restored afterwards). The r53 verbatim copy broke the
  `pcrel|sdata4` FDE encodings, which is what sent C++ catches to garbage
  landing pads (ABSW2/ABR exceptions, Minecraft worker deaths around
  `N3web4http14http_exceptionE`). Bounded walker with overflow-safe bounds
  (`eh_frame_walk`) plus four walker tests.
- Bare lock-free dispatch: the volume class (`memcpy`/`memmove`/`memset`/
  `memcmp`/`memchr`/`bzero`, the `str*` family, the pthread no-op family,
  `objc_autorelease`/`objc_storeStrong`) now runs WITHOUT the environment
  lock - plain fn pointers fetched from an atomic slot table, with the
  locked twin kept for tests and fallback. Minecraft world generation and
  C++ std::string churn no longer serialize worker threads on the env lock.
- Guest-call counting batches per thread (fold every 256): 256x less global
  atomic traffic on the trace counter at world-gen call rates.
- Clippy is clean under `-D warnings` again with a documented style policy
  (C-port keeps indexed walks, fixed arg lists); the sweep also fixed a real
  overflow-check bug in the new eh walker bounds and pinned the JPEG
  `1/sqrt(2)` constant to `f32::consts::FRAC_1_SQRT_2` (spec exact).

## Round 53 — ABSW2/ABR crash fixes from your logs + dispatch hot-path cuts

### Crash fixes (from the two new logs)
- **Angry Birds Star Wars II**: the typed C++ throw now works (the r51 RTTI
  fix is confirmed by your log - `N4util4JSON10ParseErrorE` propagates),
  but unwinding then jumped to garbage addresses (0x7a9a... heap, SIGILL
  on unmapped memory) or aborted, varying run to run. Root cause found:
  Mach-O `__eh_frame` sections are not required to carry the zero-length
  terminator entry that `__register_frame` parses until - the scanner ran
  past the section end and registered bogus FDEs whose landing pads were
  heap garbage. `register_eh_frame` now takes the section size and
  registers a private copy with an 8-byte zero terminator appended, so the
  game's own `catch` blocks can actually catch the JSON ParseError.
- **Angry Birds Reloaded (Unity)**: implemented the missing
  `sched_get_priority_min` / `sched_get_priority_max` (Darwin's real
  answers: 15 and 47 for every valid policy, EINVAL otherwise; Unity maps
  its thread priorities through these at startup). +2 tests.

### Performance (every HLE transition gets cheaper - MC 1.17-class games hit these paths hundreds of thousands of times per second)
- **TLS-base and counter read patch sites now bypass all bookkeeping.**
  Guest code reads its thread-local base (errno, locale, allocator
  thread-locals) and the system counter through patched instructions; each
  used to pay the call counter, the signal pump, and two perf-timer reads.
  They now answer straight from the per-thread TLS cache / emulated
  counter. Syscalls keep the full path.
- **The async-signal pump no longer locks a mutex on every dispatch.** A
  relaxed atomic counter answers "no signals pending" (the 99.99% case) in
  one load; the queue mutex is only taken when a signal was actually
  queued.
- Small-file open previews (the diagnostic content dumps) now read 512
  bytes instead of re-reading whole files, capped at 64 entries - less
  startup I/O and less log flooding during Minecraft-class loading.

## Round 52 — deep hot-path performance (lock-free dispatch lock, receiver cache, hardware clock) and a compatibility batch (real NSRegularExpression)

### Performance (every HLE call is now cheaper)
- The environment lock's uncontended path is now LOCK-FREE: a single CAS
  on an atomic owner/recursion word, with the parking mutex + condvar used
  only under contention. The release side clears the owner BEFORE checking
  waiters and parked threads re-check under the parking mutex, so lost
  wakeups are impossible (stress-tested: 4 threads, mixed recursion +
  release_all/reacquire cycles, plus a parked-waiter wakeup test).
- objc msgSend fast path: a thread-local two-entry receiver cache maps
  receiver -> (class pointer, kind) so repeated sends to the same objects
  skip up to five hash lookups per call.
- Selector names are interned as process-lifetime strings: host IMPs get
  them with zero allocations (was: a String clone per call).
- The crash-ring noise policy (name matching against the spam lists) is
  precomputed per symbol at registration instead of running on every call
  in trace mode.
- Per-call perf counters use the ARM64 `cntvct_el0` counter (~5ns) instead
  of clock_gettime (~20ns) twice per call; host tests fall back to a
  monotonic clock.

### Compatibility (from real device logs)
- **NSRegularExpression is REAL**: a compact backtracking engine (literals,
  `.`, classes with ranges/escapes, `* + ? {n,m}` with lazy variants,
  alternation, groups with captures, `^ $`, `\b \B`, `\d \w \S`-style
  classes, case-insensitive and dot-all options) backing
  regularExpressionWithPattern:options:error:, match counting, first
  match, matches arrays, template replacement with `$N` group references,
  and NSTextCheckingResult ranges. 7 engine tests.
- NSFileManager `URLsForDirectory:inDomains:` returns real sandbox URLs
  (Documents / Library / Caches / Application Support).
- NSLocale `displayNameForKey:value:`, NSURL `setResourceValue:forKey:error:`
  (attribute writes succeed), UIDevice batteryState/batteryLevel and the
  orientation-notification generation pair, UIViewController lifecycle
  base implementations (viewWill/DidAppear and friends), GCController
  `controllers` (empty array) + wireless discovery start/stop,
  SLComposeViewController availability (false), CTTelephonyNetworkInfo
  provider/radio access getters. These also silence the startup log spam.

## Round 51 — the ABSW2 throw crash root cause (corrupted RTTI vtables), MC 0.10.4 audio via Android MediaCodec, full Swift runtime surface, parallel app scan

### Critical: why ABSW2 still crashed after the throw fix, now fixed for real
- The tail-forward from r50 worked (the game's JSON ParseError exception was
  raised on the guest stack and the unwinder found the catch), but the
  catch MATCHING then jumped into a heap buffer (the SIGILL at a heap PC):
  the C++ typeinfo vtables were registered as a single dummy zeroed block
  that was ALSO the storage for std::cout/cerr/clog/cin. Stream writes
  corrupted the "vtable", and the matcher's virtual `__do_catch` call went
  through the garbage. Fix: each stream object has its own storage, and the
  RTTI vtables for `__class_type_info` / `__si_class_type_info` /
  `__vmi_class_type_info` are REAL - the host libc++abi's own vtables when
  dlsym finds them, otherwise built-in vtables with working `__do_catch` /
  `__do_upcast` (type identity by name, single/multiple-inheritance upcast
  with offsets). Every `throw`/`catch` path in every game depends on these.

### Minecraft 0.10.4 audio
- Compressed audio (m4a/AAC, MP3, ADTS, Ogg) now decodes through Android's
  own MediaCodec/MediaExtractor - real hardware decode, no emulated decoder
  cost. The hook is wired through every Apple-audio entry point
  (AVAudioPlayer, AudioFile/ExtAudioFile reads, the AudioConverter packet
  stream - which previously fell back to reading compressed bytes as raw
  PCM and produced silence). MC 1.17's FMOD path is untouched.

### Swift runtime
- The built-in runtime IS the runtime now (the log no longer says "not
  present"): full common ABI surface added on top of the existing shims -
  dynamicCast family (with real type-identity checks), enum tag get/store
  (multi-payload + single-payload), tuple/function/generic/singleton/
  foreign metadata, associated types and conformance witnesses, opaque
  types, ObjC class bridging, init/dealloc for class instances, exclusivity
  begin/end/modify, array copy/take initialisers. `swift_conformsToProtocol`
  now answers from the conformances recorded by `swift_getWitnessTable`
  instead of always nil, and dummy metadata blocks are real zeroed memory
  the guest can take addresses of.

### Performance & loading
- The app library scan (the "discovered N apps in 2.4s" cost at every app
  open) is now PARALLEL across CPU cores: the tree walk stays serial, the
  archive parsing runs on a scoped thread pool with the cache lock only
  held for lookups. Typical 8-core speedup: 2.4s -> well under 1s cold,
  faster still warm.
- Region map: already fully mapped with O(log n) binary-search lookups
  (verified against the old linear-scan semantics in tests).

## Round 50 — C++ throws reach the game's catch handlers, typed custom resolutions, keyed-archive decoding, dispatch fast path

### Critical: C++ exception throws no longer abort the emulator
- The throw chain is tail-forwarded: `__cxa_throw` hands the host EH
  `throw`/`rethrow` pointer back to the trampoline, which restores every
  guest register and SP and jumps to it - the exception object is raised
  with the guest's own stack, so the unwinder walks only real guest frames
  to the game's `catch` landing pads. Angry Birds Star Wars 2's
  `JSON::ParseError` error path (reachable in the debug-crash build) is
  handled by the game instead of dying in `std::terminate` on the
  unwind-table-less Rust dispatch frames.
- The dispatch frame is fully unwound before the forward (the env lock is
  released), so handlers that re-enter code are safe.

### Custom render resolution
- New "Custom resolution (px)" fields under Resolution scale: type any
  width/height from 160 to 4096; empty fields fall back to the device
  model's native resolution. The value feeds `base_resolution()` before
  the scale multiplier.

### GD / Foundation
- `+[NSKeyedUnarchiver unarchiveObjectWithFile:]` and
  `unarchiveObjectWithData:` are real: keyed archives (NSKeyedArchiver
  format) decode object-graph-wise into NSDictionary/NSArray/NSString/
  NSNumber/NSData/NSDate; plain plists pass through.

### Performance
- objc dispatch fast path: cached method lookups (class pointer + selector
  pointer + meta flag) short-circuit before any String allocation - guest
  IMPs call straight through; only host IMPs resolve the selector name.
  Unknown selectors keep the KVC/property fallbacks.
- file-read preview logging is limited to sandbox files (bundle assets no
  longer pay a metadata stat + hash scan per read-only open) and dedup is
  O(1).

## Round 49 — the log now saves and displays, old-game audio decodes in-process, exception runtime ships with the APK
- **"The log doesnt save" root cause**: the Logs tab runs in the UI process, where the sandbox root was only remembered when a game runs in *that* process - after the game crashed the APK and Android relaunched it, `getLogs()` found neither the ring nor the session file and showed "(no log lines yet)". The session root is now discovered (JNI `rememberSandboxRoot` from `MainActivity`, plus a probe of the standard app-external paths), and `nativeGetLogs` prefers the persisted session file over the fresh process's ring, so the Logs tab shows the crashed session in full - including the `crash.log` header.
- **Old-game audio (Minecraft 0.10.4 class), inspired by HyperHLE-Reborn's audio_toolbox stack**: new `audio_file` module with real Apple-audio decoding - CAF (`lpcm` 8/16/24/32-bit int + float, `ima4`), AIFF/AIFC (`NONE`/`twos`/`sowt`/`ima4`/`alaw`/`ulaw`), WAVE (PCM, IEEE float, A-law, mu-law, IMA ADPCM blocks) - all decoded to interleaved s16 and pushed through the shared audio ring (no new threads; driven by the existing audio tick). Old engines load sounds through `AudioFile*`/`ExtAudioFile*` and Android's MediaPlayer cannot play CAF/AIFF/IMA4 at all, which is why 1.17 (FMOD, own decoders) worked while 0.10.x stayed silent.
- **Real AudioToolbox file APIs**: `AudioFileOpenURL/Close/GetProperty{Info}/ReadBytes/ReadPacketData/ReadPackets`, `ExtAudioFileOpenURL/WrapAudioFileID/Read/GetProperty{Info}/Dispose`, and `AudioServicesCreateSystemSoundID/PlaySystemSound(WithCompletion)` are implemented over the decoder (files are reported as `lpcm` s16 so engine-side AudioConverters reduce to PCM copies). `AudioConverterNew` now records real source/destination formats per handle and `AudioConverterFillComplexBuffer` actually runs the engine's input callback and converts PCM/IMA4/A-law/mu-law instead of being a no-op.
- **AVAudioPlayer plays Apple containers natively**: `play` on a CAF/AIFF/WAV (incl. IMA4) file decodes in-process into a loop-aware ring player (stop/pause wired); mp3/m4a/ogg keep going through Android's MediaPlayer. This is the missing half of "audios work different for older games".
- **ABSW2 crash class - the exception runtime now reaches the device**: the APK did not package `libc++_shared.so`, so the r48 EH forwarding could never resolve `__cxa_throw`/`__register_frame` on Android and every guest `throw` stayed fatal. The CI now bundles the NDK C++ runtime into `jniLibs`, so guest C++ exceptions unwind to guest `catch` blocks for real. The user perf commits (`f03fb7b..ec82925`: SWAR strcmp, alloc-free strcasecmp, blitter staging, objc imp memo) were audited end-to-end and are kept - the memo's `method_gen` invalidation is complete at every mutation site, and the string compares are region-bounded and semantics-preserving.
## Round 48 — the universal audio silence, crash-proof logs, real C++ exception unwinding, lock fast paths
- **Why no game ever made a sound: every audio push used a `try_lock` on the display buffer and silently DROPPED the PCM whenever frame compositing held the lock.** Audio now lives on its own dedicated ring (`AUDIO_RING`, same 0.5 s cap, blocking locks) - it never competes with frames and never drops samples. This is the fix for "I still can't hear anything".
- **Audio hardening for engines that never reach the pump**: `AudioUnitRender` is now a real PULL implementation (previously a no-op, so pull-style engines read empty buffers and muted themselves); `MaximumFramesPerSlice` reports 4096 instead of 0 (engines treat 0 as broken hardware); every `...error:` AVAudioSession setter now clears the `NSError **` out-param (engines that don't pre-nil it saw garbage and disabled audio). One-time `audio:` probes on AudioUnitSetProperty/AudioUnitRender/AudioSessionSetProperty join the r47 set - the next device log shows the engine's entire audio init sequence.
- **Crash-proof logging (the "at least save the log" ask)**: session logs are now per-session timestamped files (`logs/session-YYYYMMDD-HHMMSS.log`, history pruned) instead of one `last-session.log` that every launch truncated, and `crash.log` is rotated aside (`crash-*.log`) instead of being destroyed on relaunch - the previous behavior wiped exactly the evidence we needed at the moment it mattered. Log lines were already written through per-line; now the file always survives the next launch.
- **Real C++ exception unwinding (`eh.rs`)**: guest `throw`/`catch` pairs used to be unconditionally fatal - `__cxa_throw` stopped the whole session and `__gxx_personality_v0` was a no-op, so no guest `catch` could ever match (ABSW2 dies on a `util::JSON::ParseError` it would recover from on a real device). The host's real libc++abi is now dlsym'd and forwarded (`__cxa_throw`, `__cxa_allocate_exception`, begin/end_catch, rethrow, personality), and each loaded image's `__TEXT,__eh_frame` is registered with the host unwinder so guest frames unwind to guest landing pads. Only a genuinely uncaught exception ends the session (with a full crash snapshot, now persisted). Falls back to the old fatal behavior if the host pieces are missing.
- **Stall hardening**: the no-op `std::condition_variable` shadow registrations in the dispatch table are removed - real wait/notify hooks from `pthread_native` can no longer be overwritten by registration order (lost wakeups = the "game hangs forever" class).
- **Performance (safe)**: `pthread_mutex_lock`/rwlock acquisitions now try-lock first while holding the env lock and only release it for a genuinely blocking wait - uncontended acquisitions (the overwhelmingly common case for worker-thread workloads) skip the release_all/reacquire round trip entirely. Lock ordering and guest-call semantics provably unchanged. Plus the audio-ring split removes cross-thread contention on the display buffer.


## Round 47 — the PR #8 crash root cause: unflushed I-caches, audio verified end-to-end, lock contention
- **The AB "whole emulator crashes, logs are empty" bug — root-caused to PR #8's stub machinery and fixed without losing its performance.** The lazy trampoline pool writes executable ARM64 stubs but flushed the I-cache only at image-load time, so any stub allocated later (late-loaded frameworks, dynamic HLE synthesis — exactly what plugin-loading games do) could execute stale cache lines: a wild jump that takes down the whole process with nothing in the logs. Every stub allocation (`alloc_host_stub`, `alloc_patch_stub`) now flushes its own range immediately. The perf PR #8 bought (lazy bind, stub pools, objc classlist reader) is kept.
- **`sys_icache_invalidate` / `sys_dcache_flush` were silent no-ops** - any engine that patches or generates code at runtime ran stale instructions (same wild-jump class). Both now do real cache maintenance via the audited `aarch64_clear_cache_range` path.
- **Guest method IMP validation** (PR #8's classlist reader hardening): method-list entries whose IMP doesn't land in a real image's executable segment are skipped instead of registered - a misread section can no longer install a wild jump as a callable method. Relative and absolute list formats both checked; host wins rule kept.
- **Audio: audited fully-implemented end-to-end** (the "I can't hear anything" investigation). Every layer verified: AudioUnit/AUGraph/AudioQueue render callbacks (self-clocking pump), OpenAL full mixer (buffer formats mono/stereo 8/16-bit at ANY rate, per-source gain/pitch/loop/queue), AVAudioPlayer → Java MediaPlayer path, lpcm decode (int8/16/32, float32/64, mono..8ch, interleaved or not), resampler at every sample rate, JNI pull → AudioTrack (USAGE_MEDIA, low-latency with fallback, started from onResume). One-time `[audio]` diagnostics now log the first use of each path so a device log proves which engine audio actually fires.
- **Env lock: bounded optimistic spin** before condvar parking in the reentrant mutex. HLE handlers are overwhelmingly short, so brief spinning absorbs contention without park/unpark round trips. Ownership, ordering, and the guest-call `release_all`/`reacquire` semantics are provably unchanged (the deep-lock sharding stays out per the no-semantics-change rule; the objc inline cache and user's memo caches already removed the hottest pressure).
- **Unslop**: three unused imports deleted; the stock test suite stays 251 green with clean clippy.


## 2026-12-13 — Round 46: real Metal translation, Swift runtime loading, crash logs that survive

- **Real Metal shader pipeline** (the `metal2vulkan` idea, with GLSL ES 3.0
  as the first backend so the device GPU does the work): `newLibraryWithSource:`
  now compiles MSL for real - a new front end parses the practical subset
  (`[[attribute/ buffer/ texture/ position/ color]]`, stage-in structs,
  device vertex buffers, `metal_stdlib` builtins) and generates GLSL.
  `newFunctionWithName:` resolves actual entry points (a missing one is nil),
  pipeline states translate both stages up front, and `drawPrimitives:` /
  `drawIndexedPrimitives:` run the translated programs on the GPU through
  the GLES driver into the shared display path. Compiled metallibs (AIR
  bitcode) cannot execute yet - their objects resolve by name and the draw
  path reports the gap; unsupported shaders fall back to the previous
  texture blit, so nothing regresses.
- **Swift runtime loading**: the emulator now prefers a real Swift standard
  library (the Swift Android SDK's `libswiftCore.so`, found via
  `I2D64_SWIFT_RUNTIME_DIR`, the library directory, or
  `/data/local/tmp/i2d64-swift`) and forwards `swift_allocObject`/retain/
  release family calls to it; the built-in shims remain the fallback, and
  Minecraft (no Swift) is unaffected either way.
- **Crash logs that survive**: fatal signals and Rust panics dump the recent
  log ring + last objc sends to `logs/crash.log` (pre-opened before any
  crash) and the Logs tab surfaces it after the `:game` process dies hard -
  a black screen no longer means empty logs.
- **objc dispatch fast path**: a two-entry per-thread inline cache in the
  style of GNUstep libobjc2's `objc_msgSend` probes before the hash lookup;
  the generation-stamped invalidation from the crash fix is preserved.

## 2026-12-13 — Round 45: crash-proofing the method cache + the GD method batch

The contributor's two performance PRs (frame blitter staging buffer, objc
method-lookup memoization, SWAR strncmp / allocation-free strcasecmp) were
reconciled with main and kept; this round hardens them and fills the method
gaps the game logs kept naming.

- **Crash fix - objc method cache invalidation**: registering a class,
  category, or ensure-class creation now bumps the cache generation.
  Previously only individual method additions did, so a memoized guest IMP
  could outlive its class re-registration and jump to freed code - the
  "whole emulator dies, log just stops" failure mode.
- **Crash fix - bounded string scans**: the SWAR/quick-scan string compares
  clamp reads to the tracked memory region end (PROT_READ) instead of
  trusting the one-megabyte read ceiling at pointer edges.
- **Geometry Dash method batch** (each was a silent nil): NSDictionary
  `dictionaryWithObjectsAndKeys:` (stack varargs), `dictionaryWithContentsOfFile:`
  (real XML/binary plist parsing), NSString `stringWithString:`,
  `compare:options:`(range:), `stringByReplacingOccurrencesOfString:...`,
  `isAbsolutePath`, `sizeWithFont:constrainedToSize:` (real metrics),
  `drawInRect:withFont:lineBreakMode:alignment:` (embedded 5x7 stroke font
  rasterized into the image context), NSValue `valueWithPointer:`/
  `pointerValue`, `applicationState`, `performSelectorInBackground:withObject:`,
  CADisplayLink `addToRunLoop:forMode:`, and real UIGraphics image contexts
  (the current-context/image pair now round-trips actual pixels instead of
  returning empty objects).
- **Present log gate fixed**: presents logged exactly once because the gate
  shared the frame counter with the compositor; a dedicated counter now logs
  every 300 presents.

## 2026-12-12 — Round 44: dispatch forensics tooling + launch safety

- **Silent-override audit**: every NSString class factory now prefers the
  guest's own implementation when present (`log_missing_objc_method` names
  the ones we still fill in), matching the instance-side policy.
- **RawCall framing**: every call-frame snapshot carries the text callee and
  tid, so the LAST OBJC SENDS export can be attributed per thread.
- **Launch safety**: the emulator binds to the fastest CPU cluster and gives
  worker threads elevated scheduling priority (matches the device's big-core
  game threads).

## 2026-12-13 — Round 44: frozen-splash root causes (host-method shadowing) + thread-attributed call capture + fast-core pinning

- **Why games froze at the splash with a live loop (GD, and likely
  ABSW3/AB Reloaded class stalls)**: guest method lists parsed from images
  (lazy frameworks, static libs, categories) could **overwrite host
  implementations** of the same selector. When `-[EAGLContext
  presentRenderbuffer:]` was shadowed by a real-framework stub after the
  first frame, every later present silently returned nil - the game loop ran
  at 13k fps behind a frozen launch image. Guest method lists now never
  shadow an existing host implementation.
- Missing `-[Class sel]` dispatches now log once per selector instead of
  silently returning nil - the next exports name any other selector lost
  this way.
- **Call capture upgrades for the stuck/crash reports**: each ring entry
  now records the guest thread id (per-thread tails for stalls), follows
  x0 when it is a libc++ string to snapshot the text it holds (the ABSW2
  JSON document that crash-time decoding could never see), and the decode
  prints the content beside the raw bytes.
- **Speed**: emulation threads (session + every guest worker) pin
  themselves to the fastest CPU cluster and try to raise their priority -
  scheduling hints only, no locking/threading semantics change. Combined
  with r43's per-call allocation cuts this is the first slice of the
  whole-emulator speed pass; ObjC method caching and lock semantics remain
  untouched by design.

## 2026-12-13 — Round 43: GD present-path root cause + call-context capture + first safe speed cuts

- **Frozen-frame root cause (GD 12k-fps splash)**: guest GL renders into the
  software DisplayBuffer, but EAGL present preferred the native ANGLE
  framebuffer — when that publish failed (incomplete FBO), present returned
  failure and **skipped the software publish**, freezing the last displayed
  frame while the game loop kept running. Present now falls back to the
  software DisplayBuffer publish (and reports success), so a game that
  renders through the rasterizer always reaches the screen.
- **At-call string capture**: the crash ring now snapshots the first 32
  bytes behind x0 when each call is recorded. Crash-time decoding happens
  after the caller's buffers are freed/reused, which is why ABSW2's
  failing JSON document was unreadable in past reports — the next crash
  report will show the text as it was at call time.
- **Last-ObjC-sends ring in every export** (trace exports append it; the
  r42 one only existed on one exit path) — the next logs localize what a
  silent Unity stall was messaging.
- **Speed, very conservatively**: removed the per-call String clone in the
  traced-call path (flood-coalesced calls now allocate nothing), removed
  the per-msgSend String clone for stub-carried selectors (stack copy),
  and skipped the objc-sends ring lock entirely on untraced runs. ObjC
  method caching and all locking/threading semantics remain exactly as
  before by design.
- mac pin: cmake 4.3.3.

## 2026-12-14 — Round 42: NSLogv (Unity), present backstop for self-rendered frames, string decode fix

### Fixed
- **NSLogv implemented** (with the full ObjC format handling: %@ objects,
  %d/%u/%x/%f families, va_list argument source). Unity engines call this
  from their C logging bridge - Angry Birds Reloaded (also a Unity game)
  hard-crashed on `missing:_NSLogv`.
- **presentRenderbuffer backstop**: when a game presents without any
  usable renderbuffer (Geometry Dash renders into its own framebuffer and
  never binds one), the present path now reads whatever framebuffer the
  game is rendering into - using the game's viewport as the size - and
  grows the EGL surface when the game renders into the default one.
  Present failures also log the exact reason once instead of a generic
  message.
- **Crash decode now shows C++ string contents for long strings too**
  (the earlier version only decoded short/empty string objects; long-form
  objects were shown as raw header bytes).
- The last Objective-C sends are now recorded in normal session exits
  too, not just crash reports - silent hangs become visible even when the
  user closes the game by hand.

### Notes
- Round 41's fixes were in the tested build (the sysctl probes show as
  answered in these logs). Geometry Dash presents with no bound
  renderbuffer at all, which is why the r41 adopt path could not fire -
  the new backstop covers exactly that case.
- Angry Birds Star Wars 2's JSON parse input will be visible verbatim in
  the next crash log thanks to the string decode fix.
- ABSW3 (Unity) remains a longer engine project; its next exit log now
  carries the message trace needed to localize its startup stall.

## 2026-12-14 — Round 41: Geometry Dash presents again, crash logs show real strings, NSThread, sysctls, notch fix

### Fixed
- **Geometry Dash stuck on splash despite rendering frames** (the HUD
  counted 13k frames while the screen froze): games that size their own
  renderbuffer (Cocos2d-x and friends) never triggered the drawable
  allocation, so every `presentRenderbuffer` failed and the splash never
  updated. The present path now adopts the game's own renderbuffer as
  the drawable.
- **Crash reports decode C++ string objects**: call arguments that point
  at a libc++ string object now show the actual characters (or hex) being
  parsed/formatted, not just the object header. This is the tool that
  will pin the remaining Angry Birds JSON parse exactly.
- **CPU/sysctl probes answered** (`hw.cputype`, `hw.cpusubtype`,
  `hw.cpu64bit_capable`, `hw.optional.*`, `hw.physicalcpu_max`,
  `hw.logicalcpu_max`, `sysctl.proc_native`, `machdep.cpu.*`): Minecraft
  1.17 and Unity games hit these during startup and fall through slow
  fallback paths on ENOENT - they now get fast, correct answers.
- Notch/cutout: the full-page config and compatibility screens now pad
  past the status bar and display cutout (the black notch no longer sits
  on top of the title).

### Added
- **NSThread** real support: `detachNewThreadSelector:toTarget:withObject:`
  spawns a genuine worker thread (self-registering its guest stack just
  like pthread workers), `performSelector:onThread:withObject:waitUntilDone:`
  honors the blocking contract, `performSelector:withObject:afterDelay:`
  schedules a delayed perform, `sleepForTimeInterval:` works. The FNAF
  family's silent startup hangs are the prime target.
- **Last-Objective-C-sends ring**: when a game stops making calls without
  crashing, the session report now shows the last 24 messages it sent -
  silent hangs become diagnosable from a single log.
- Tapping a game's icon in the library opens its Game Compatibility page.

### Notes
- Angry Birds Star Wars 2 still fails with the same JSON parse, but the
  investigation showed its data files are internally encrypted and the
  %g formatting it uses is correct; the new string-content crash decode
  will expose the exact parse input in the next log.
- ABSW3 turns out to be a **Unity** game (UnityFramework) - full Unity
  support is a large engine project; the sysctl groundwork is in and the
  next logs will show where its startup stops.

## 2026-12-14 — Round 40: Minecraft breakage reverted and fixed, config UX, driver import, NEON

### Fixed
- **Minecraft runs again** (round 39 broke MC 0.10.4 blackscreen and MC 1.17
  stuck on splash). The C++ exception-forwarding experiment is reverted in
  full, and three real bugs it coincided with are fixed:
  - crash reporter no longer panics on its own decode path (copy size
    mismatch), which had replaced proper crash reports with "guest HLE panic";
  - the libc++ string fast paths now keep the c_str() trailing NUL (and
    reserve room for it) — a missing NUL corrupted string tails, which is
    exactly the kind of path/title garbage a blackscreen follows;
  - the call-log snapshots argument registers before the call runs (they
    were captured after, so x0 showed return values);
  - the stat cache is invalidated on chdir so relative-path stats can't
    go stale.
- **Custom driver import**: driver .so files that link system libraries
  (e.g. `libhardware.so`) failed to dlopen from app storage. Missing system
  dependencies are now pre-loaded from the standard system directories and
  the load retried, both at import validation and at driver application.

### Added
- **Per-game config**: new master switch "Use custom per game config" at the
  very top (OFF by default). Off = the game follows the global settings
  (exactly as before); on = the per-game values below override them. The
  dialog now opens full-page.
- **Device picker is deduplicated**: only devices with different parameters
  (screen/scale/native resolution) are listed — the newest of each class.
- **iOS 27-style settings**: toggles are green when on and gray when off,
  with a clean sans (SF-style) typeface throughout the switches.
- **Optional native C library** (`src/native/fastmem.c`, built by build.rs
  when a C compiler is available): ARM NEON accelerated raster fills, wired
  into the framebuffer fill path, with byte-identical reference tests. Falls
  back to the pure-Rust fill when no C compiler exists — the build never
  depends on it.
- Library badges (arm32/arm64 etc.) no longer wrap.

### Notes
- The Minecraft breakage was investigated on both reports; the reproducible
  bugs above are fixed and the reverted experiment is not coming back without
  on-device proof. The ABSW2 JSON crash moved error wrappers (its own files
  are internally encrypted; the improved call log now shows real arguments
  and file previews), the string fix may resolve it — if it still crashes,
  the next log will show the exact parse input.

## 2026-12-13 — Round 39: real C++ exception handling, loading-time CPU fixes, Custom driver import, per-game config

- **Guest C++ exceptions now actually unwind** (the root fix for Minecraft's
  long loads and the ABSW2/Minecraft crash class): the cxxabi imports
  (`__cxa_throw`, `__gxx_personality_v0`, catch machinery) used to be stubs
  that killed the thread/app on every `throw`, so library-internal
  try/catch (HTTP clients, JSON parsers) never ran. They now resolve to the
  host's real libc++abi, guest `__eh_frame` sections are registered with the
  unwinder, and guest `catch` handlers run. A terminate-handler fallback
  keeps the old crash-report behaviour for truly uncaught exceptions.
- **Loading-time CPU**: the crash-call ring formatted and cloned argument
  strings for every traced HLE call (100k+/s) - it now stores raw registers
  and decodes only at crash time. `string::push_back`/`append` fast paths
  remove the per-call string round-trip (the #1 CPU sink in MC 1.17's
  loading phase). `stat(2)` results are cached and invalidated on any
  sandbox mutation (the "syscall caching" ask).
- **Custom driver** (new Settings section): import a Vulkan driver zip
  (e.g. Turnip v26.2.0 R5) with real validation - dlopen check,
  vkGetInstanceProcAddr, Vulkan API version probe, GPU-family check - shown
  by name, with a "Use system default" option. Each driver gets its own
  shader cache namespace, and loader-override + diagnostics go to the log.
- **Per-game config** (library): each game row now has a Config button
  (between Play and Log) with device/render-scale/backend/overrides, and a
  "Reset to global" button that returns the game to the current global
  settings. The bundle ID only appears when you tap a game open.
- **ABSW2 diagnostics**: small file reads are previewed in the log and the
  crash ring decodes binary buffers as hex previews, so the JSON parse
  failure shows exactly what was parsed.

## 2026-12-14 — Round 38: game crash fixes (ABSW2, Geometry Dash), offline fast-path, Force Composition setting, tall-screen resolution, audio route

- **Angry Birds Star Wars 2 fix**: fresh installs seeded `fusion.registry` as a
  0-byte file and the game's JSON parser threw "Unexpected EOF" on read-back.
  Registries are now seeded as valid empty JSON (`{}`).
- **Geometry Dash fix**: `strtok`/`strtok_r` lossily decoded guest strings as
  UTF-8 and sliced them by byte offset — panics and corrupted tokens on
  high-byte (binary) strings. Both are now byte-exact with a binary-safety
  regression test.
- **Offline fast-path** (reachability): SCNetworkReachability now reports
  Reachable/Direct when the network toggle is on and fully unreachable when it
  is off, so Xbox Live/libHttpClient fail instantly instead of queueing
  doomed requests that stall loads for minutes.
- **Force Composition** (new Settings toggle, touchHLE-style, OFF by default):
  composites UIKit view backgrounds over the GL frame each frame — for games
  whose HUD panels/dialogs vanish behind the GL layer. Off = old fast path.
- **Tall-screen resolution**: the guest frame clamp was 2048px, silently
  shrinking iPhone 18 Pro Max (2868px native). Raised to 4096.
- **Audio**: AudioTrack moved to USAGE_MEDIA (follows the media volume slider;
  USAGE_GAME can stay silent on some devices) and the audio telemetry now
  reports peak sample level to confirm the decode chain is producing sound.
- **Cache limits** (S23U): ANGLE program-binary cache cap raised 32MB → 64MB.

## 2026-12-14 — Round 37: audio overhaul, loading hang root cause, Metal -> Vulkan top priority, ES1 on GPU

### Fixed
- **Silent audio** — AudioUnit render callbacks now honor the PCM format the engine
  declares (`AudioUnitSetProperty` StreamFormat / `AudioQueueNewOutput` inFormat):
  float32 / s16 / s32, mono/stereo, interleaved or not, with resampling to the
  44.1 kHz AudioTrack ring. FMOD-style float32 output previously got misread as
  s16. `AudioUnitAddRenderNotify`/`RemoveRenderNotify` now register real
  callbacks. The Java AudioTrack no longer swallows construction failures —
  every failure is logged, retried once a second, and falls back from
  low-latency to a classic track. A one-line telemetry report (format, callback
  count, ring depth) logs every ~5 s so silence is diagnosable from the log.
- **The endless loading screen (root cause found)** — the CA-certificate fallback
  had two always-false checks (`windows(11)` vs a 12-byte marker, and a DER
  length mask that matched no real certificate). The bundle always came back
  empty, the guest's OpenSSL failed to load its cert.pem, the Xbox Live HTTP
  thread threw `http_exception` and died, and Minecraft 1.17 waited on it
  forever. Both checks are fixed and regression-tested, more Android CA stores
  are scanned (`/apex/com.android.conscrypt/cacerts` first), the cache falls
  back to the temp dir, and a real embedded self-signed CA keeps the file
  loadable as the absolute last resort.
- Missing ES2-core forwarders on the GPU path (glFrontFace, glCopyTexImage(Sub)2D,
  glBlendEquation(Separate), glBlendColor, glLineWidth, glFinish, query calls,
  glIsEnabled/glIsTexture/glValidateProgram) — same list as round 36.

### Performance
- **"Metal -> Vulkan" is now the real, top-priority backend** — the default
  `vulkan` setting previously fell through to the native GLES driver; it now
  selects the ANGLE driver explicitly on the hardware Vulkan device
  (MoltenVK-style direct translation) and is the fallback for every other
  backend. Only an explicit "OpenGL ES 3.2" choice tries the system driver
  first — and falls back to Metal -> Vulkan if it fails.
- **ANGLE program cache** (EGL_ANGLE_program_cache_control, verified against
  ANGLE's eglext_angle.h): compiled programs persist per game across sessions
  and are seeded at startup, so shader/pipeline compilation is paid once.
- **ES1 games render on the GPU** — fixed-function engines (Clickteam Fusion /
  Five Nights at Freddy's, cocos2d-x / Geometry Dash) open GLES 1.1 contexts on
  ANGLE's Vulkan path: ~45 fixed-function entry points plus real gluPerspective/
  gluLookAt/gluOrtho2D matrix math, resolved optionally so trimmed drivers fall
  back to the software rasterizer untouched.
- **Loading speed** — the libc++ string fast paths return (zero-allocation SSO
  copies and byte-view compares, the single biggest HLE cost in the loading
  profile: ~1 s per 2 s window); texture/GL caches from round 34 stay reverted.

### Logging
- Session logs grow from the 64 KB tail cap to **512 KB** (saved file + crash
  screen), the line ring is 8x larger and the traced-call ring 4x.

## 2026-12-14 — Round 36: revert rounds 34-35; GPU everywhere; BGRA color fix

### Reverted
- Everything from rounds 34 and 35 (PRs #69 and #70) is gone — the workspace is
  byte-identical to `bc3798c` (round-33, PR #68) again. The draw-call elision cache
  that caused black boxes and wrong textures, the texture decode cache, the HLE string
  fast paths, and the IPA extraction identity stamps are all removed.

### Fixed
- **Purple / wrong colors (red-blue swap)** — iOS games upload texture pixels as BGRA
  (`GL_BGRA`); GLES drivers expect RGBA. Texture uploads now swap the bytes and give the
  driver plain RGBA (honoring the guest's unpack row length/alignment). Unit-tested.

### Performance
- **GPU rendering on everywhere by default** — ES2 games (Minecraft 0.10.4) now open on
  the native GLES bridge (ANGLE Vulkan GPU) like ES3 games always did; only ES1
  (fixed-function) stays on the software rasterizer. ES2-core entry points the forwarder
  was missing (glFrontFace, glCopyTexImage(Sub)2D, glBlendEquation(Separate), glBlendColor,
  glLineWidth, glFinish, glGetFloatv/glGetBooleanv/glGetBufferParameteriv/glGetAttachedShaders,
  glIsEnabled/glIsTexture/glValidateProgram) are forwarded so ES2 games render correctly
  on the GPU. The Software Rendering setting (CPU backend) remains the escape hatch.

## 2026-12-13 — Shader precompile screen + persistent shader cache
- New persistent shader cache in `sandbox/shadercache/`: when a program
  links, the driver's own program binary is saved keyed by shader
  sources + attrib bindings + driver identity. Later launches replay the
  binary (`glProgramBinary`) instead of recompiling GLSL; a bad, stale or
  driver-updated entry self-heals with the real compile+link. First
  launch builds the cache while you play; every launch after that shows
  the new centered "Precompiling shaders X of Y" overlay while all stored
  programs are validated and the driver's pipelines are warmed, then the
  game starts.
- The overlay also reports live compile counts during the first world
  load ("Compiling shaders (N cached)").
- Removed the Pause button from the performance-stats HUD (Menu stays).
- The missing `cert.pem` fallback is now loud and thorough: DER-encoded
  Android CA store entries are converted to PEM, more host CA locations
  are scanned, and every failure step is logged — the goal is keeping
  libHttpClient's worker thread alive instead of dying on an uncaught
  `http_exception` mid-load.
- `objc_msgSend` no longer double-enters the trace ring through a side
  door (flood-filtered at dispatch level already), and its stub-selector
  check no longer allocates on every call; the trace noise list checks
  the flood symbols first, making the per-call pre-check cheaper.

## 2026-12-13 — MC 1.17 loading: strcmp fast path, flood filtering, CA bundle
- `strcmp`/`strncmp` compare unsigned bytes directly in guest memory.
  The old body copied both arguments into heap `String`s through a lossy
  UTF-8 round-trip on every call — two allocations and two copies per
  call, at 100k+ calls per second during world loading. (Binary keys
  with bytes >= 0x80 now also compare exactly like real libc.)
- The trace noise filter drops the remaining pure-function floods
  (`strcmp`/`strncmp`, `memcmp`, `memcpy`, `memmove`, `push_back`) and
  render-state spam (`glVertexAttribPointer`, `glBindBuffer`, `glUniform`,
  `glDraw*`, `glTexImage*`, `glBindTexture`, `glTexParameteri`) — together
  hundreds of thousands of identical-shape calls per second across both
  Minecrafts. Condition waits, I/O, syscalls, lock lifecycle, math and
  rare GL (shader/link/compile) stay in the crash-call ring; verbose mode
  still traces everything.
- Missing `cert.pem` (libHttpClient looks for its OpenSSL bundle at a
  build-machine path) now falls back to the host's CA certificates,
  cached in the sandbox — strictly closer to real iOS than ENOENT, and
  it keeps the HTTP stack from unwinding a worker thread on a cert load
  failure.

## 2026-12-13 — Minecraft 1.17 fps: cheaper hot calls, smarter clock boosts
- The trace noise filter now also drops lock/unlock pairs (`std::mutex`,
  `pthread_mutex_*`, `try_lock`) and `_tlv_bootstrap`: together they were
  ~250k calls per second in MC 1.17, every one building log text and
  entering the crash-call ring with nothing to inspect (the guest locks
  carry no state, and every bootstrap call is identical). Condition
  waits, once/init/destroy, I/O and string algorithms stay in the ring;
  verbose mode still traces everything.
- Region lookups (run up to four times per traced call) binary-search the
  already sorted, non-overlapping region table instead of scanning it.
- The ADPF performance-hint session (Android 13+) now reports the *real*
  per-frame work duration from the render thread instead of wall-clock
  ticks, so the scheduler raises CPU/GPU clocks when the game falls
  behind the 16 ms frame target and relaxes them again at speed.

## 2026-12-13 — stop paying for discarded trace text on every call
Both Minecrafts make 140k–280k emulated calls per second, and the default
tracing path built a full formatted argument description (with C-string
peeking, eight `format!` temporaries and a linear memory-map scan) for
every single call — then threw most of it away: allocator/lifecycle
boilerplate is noise-filtered from the crash-call ring, ObjC msgSend/ARC
is skipped, and the debug log only prints in verbose mode. At Minecraft's
call rates this burned 15–30% of a CPU core on text nobody kept, on the
render thread and on the world loader.
The trace text is now assembled only when the ring or the verbose log
will actually keep it, and the remaining strings build without
per-call temporaries. Ring content, crash reports and verbose logs are
byte-identical (pinned by tests); only the waste is gone. Expect higher
and steadier frame rates in both Minecrafts and faster world loading in
1.17.

## 2026-12-12 — real device zlib, typed NSUserDefaults, JSON class-cluster
- Forwarded zlib now binds the host `libz` (`libz.so`/`libz.so.1`/`libz.1.dylib`)
  when the symbol is not in the process image — on Android nothing linked
  zlib, so Minecraft 0.10.4's LevelDB block decompression hit silent fakes
  (zero output, wrong return codes) and the world loader re-read the same
  blocks thousands of times per second until the game was unplayable. Level
 , stream layout and allocation share the guest heap as before; the graceful
  fake fallbacks remain only where no host zlib exists at all.
- NSUserDefaults getters/setters are typed: `stringForKey:` returns only real
  strings (nil otherwise), `integer/bool/float/doubleForKey:` read `NSNumber`
  values, the setters store real `NSNumber` objects, and `removeObjectForKey:`
  exists. Previously `integerForKey:` returned raw object pointers.
- `kCFBooleanTrue/False` are real objects (`kCFBooleanGetValue` reads both the
  old and new shapes), and JSON serialization / dictionary keying accept
  class-cluster names (`__NSCFNumber`, `__NSArrayM`, `__NSDictionaryM`, …) and
  value-shaped numbers regardless of name — Rovio's `util::JSON` was handed an
  empty string whenever a defaults/config graph touched a boolean or cluster
  name, and threw ParseError.
- Settings: removed the software-rendering helper description text.

All notable changes to i2D64 are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Software rendering** option in settings (off by default): routes GL through
  ANGLE's SwiftShader CPU rasterizer when the device provides it, for GPUs with
  broken drivers; falls back to the normal path with a log line otherwise.
- **Launch boosts**: the game keeps the screen on and the CPU awake (partial
  wake lock), the frame thread runs at display priority, and on Android 13+ an
  ADPF performance-hint session asks the scheduler to keep the game on the big
  cores.
- **NSJSONSerialization**: real JSON parsing and writing
  (`JSONObjectWithData:options:error:`, `dataWithJSONObject:options:error:`,
  `isValidJSONObject:`) with escapes, `\uXXXX` surrogate pairs, nested
  arrays/dictionaries and pretty-print output.
- `arc4random`, `arc4random_uniform` (rejection-sampled, unbiased) and
  `arc4random_buf` with entropy-seeded state.

### Fixed

- **Progressive in-game frame-rate loss** (games that start smooth and get
  "the longer I play the laggier", e.g. Minecraft 0.10.4): dictionary keys now
  compare by value the way real `NSDictionary` `isEqual:` does — previously any
  cache keyed by `NSNumber` missed every lookup (keys compared by object
  address), so games rebuilt and re-decompressed their world every frame and
  the backing storage grew without bound. `NSNumber` values also intern like
  iOS tagged pointers, so per-frame cache probes no longer allocate a fresh
  heap object per number touched, and `allKeys` returns the real key objects.
- `SecRandomCopyBytes` and `getentropy` filled buffers with a fixed
  predictable byte pattern; both now return real host entropy.
- Settings: switch thumbs ("toggle bubbles") and radio buttons no longer clip
  at the top of their cards.

- Device profiles now run through the iPhone 18 generation (iPhone 17 / 17 Air /
  17 Pro / 17 Pro Max, iPhone 18 / 18 Pro / 18 Pro Max, iPhone 16e); the default
  device is the **iPhone 18 Pro Max**.
- CI bundles the ANGLE driver (GLES-over-Vulkan, arm64) into the APK so the
  ANGLE graphics backend is available on every device; the OpenGL ES 3.2 and
  ANGLE backends now request real ES 3.2 contexts and the EGL/GLES driver is
  loaded at runtime per backend (native fallback with a log line when a driver
  is missing).
- Settings: **Language** (device default or a forced app language that overrides
  `NSLocale`, `+[NSLocale preferredLanguages]` and `CFBundleDevelopmentRegion`),
  **RAM limit** (device default or a fixed ceiling, reported through
  `sysconf(_SC_PHYS_PAGES)`, `sysctl(HW_MEMSIZE)` and `NSProcessInfo.physicalMemory`),
  and **Graphics backend** (Vulkan / OpenGL ES 3.2 / ANGLE).
- Device profile list extended from 10 to 23 models (iPhone 5s through 16 Pro Max,
  iPhone X/11/13/14 Pro/15 Pro, iPad 10th gen and iPad Pro 11 inch).
- Engine names in app details extended (Unity, Big Blue Bubble, King, ZeptoLab,
  Madfinger, DotEmu, Vector Unit and more) and de-duplicated: the native detector
  is the single source of truth.
- Library scan cache keyed by file mtime/size: importing one new IPA no longer
  reparses every file already in the library.
- Android shell UI: Library (folder scan + `.ipa` picker via SAF), app details
  with Mach-O inspection and launch-readiness check, Settings (device model,
  auto-stub, HLE call tracing, log level) persisted to the native core,
  a live Logs tab, and an About tab with native-core info.
- Rust-gear launcher icon (adaptive icon + legacy densities).
- JNI bridge (`NativeBridge`) exposing scan/inspect/settings/logs to the UI.
- Full GCD queue surface: `dispatch_set_target_queue`, `dispatch_queue_create_with_target`,
  `dispatch_queue_get_label`, `dispatch_queue_set_specific`/`dispatch_get_specific`,
  barriers, `dispatch_apply`, `dispatch_activate` and the queue assertions. Everything
  async still drains on the serialized main queue, so ordering is unchanged.
- Guarded C-string reads (`guest_cstring`) that also accept host-side allocations, so
  queue labels and exception names coming from plain `malloc` memory are read correctly.
- Stable dev signing key (`android/keystore/i2d64-dev.jks`) plus a rising `versionCode`
  from CI, so a freshly downloaded APK installs over the previous build and keeps data.
- Swift stdlib coverage in `crates/i2d64-hle/src/swift.rs`: `Hasher.init()` and
  `Hasher.init(_seed:)` fill the frozen 72-byte hasher state (SipHash-1-3 keyed by the
  execution seed), so Swift code that hashes stops crashing on a missing
  `$ss6HasherV…` symbol (reported with Minion Rush / FirebaseSessions).
- `getsectbynamefromheader_64` / `getsectdatafromheader_64` walk the Mach-O header in
  guest memory and return the matching `section_64` (or its loaded address and size),
  and `pthread_mutexattr_setprotocol` is accepted, so Unity and TQUIC startup no
  longer stops on those symbols.
- `Hasher.combine(_ value: UInt)` now folds words into the `Hasher` block with the
  real SipHash-1-3 schedule (`_TailBuffer.append` + `_State.compress`), so a hasher
  that is partly updated by inlined guest code and partly through HLE produces the
  same state either way (reported with Minion Rush / Bad Piggies).
- UTF-8 multibyte conversions (`mbtowc`, `mbtowc_l`, `mbrtowc`, `mbrlen`, `wcrtomb`)
  for the single emulated UTF-8 locale (reported with My Talking Tom / TQUIC).
- `mstats(3)` reports the HLE allocator's live totals, and `malloc_size(3)` returns
  the size a block was requested with instead of a flat zero: the `malloc` family
  now keeps a pointer -> size table for every block it hands out, so heap gauges
  in Firebase Performance see real numbers (reported with Hill Climb Racing).
- `Hasher.finalize()` completes the SipHash-1-3 pass (`compress` with the
  tail-and-count word, `v2 ^= 0xff`, three closing rounds) and returns the packed
  hash, so Swift hashing used by FirebaseSessions stops at the final symbol instead
  of the first one (reported with Minion Rush).
- A libxml2 subset in `crates/i2d64-hle/src/xml.rs` (`xmlNewDoc`, `xmlNewNode`,
  `xmlNewChild`, `xmlNewProp`, `xmlDocSetRootElement`, `xmlDocDumpMemory` and the
  `xmlFree*` family) builds documents in guest memory and serialises them, so ad
  SDKs that assemble XML payloads no longer stop on `xmlNewDoc`
  (reported with Hill Climb Racing).
- A session log file (`<sandbox root>/logs/last-session.log`) mirrors every log
  line to disk. The game runs in its own `:game` process, which Android kills when
  you return to the library, so the in-memory ring used to vanish and the Logs tab
  showed nothing at all after a black screen. The Logs tab now falls back to the
  previous session's file and says so.
- Frame-loop tracing at INFO: `EAGLContext initWithAPI:` reports whether the
  request went to the native GLES bridge or the software rasterizer,
  `renderbufferStorage:fromDrawable:` reports the drawable scale and result, and
  the first and every 300th `presentRenderbuffer:` reports the draw-call count and
  framebuffer size — enough to tell "never drew" from "drew black".
- Guest `stderr` is mirrored into the i2D64 log as `[guest stderr] …`, so the
  assertion or allocator message printed just before `abort()` survives in the
  crash report instead of vanishing with Android's own stderr.
- The fortified string family (`__strcat_chk`, `__strncat_chk`, `__strcpy_chk`,
  `__strncpy_chk`), which Geometry Dash World reaches through `__strcat_chk`.
  Each one compares the finished length against the caller's `destlen` and stops
  with a capacity report instead of scribbling past the buffer.
- libc++ numeric facets for the classic locale: `num_put<char,
  ostreambuf_iterator<char>>` formats integers, bools, pointers, `double` and
  `long double` honouring the `ios_base` fmtflags (dec/hex/oct, showbase/showpos,
  width with fill and adjust field, fixed/scientific/default float format),
  `num_get<char, istreambuf_iterator<char>>` parses them back (terminator
  characters stay in the stream), and `numpunct<char>` supplies the classic
  `.`/`,`/`""`/`"true"`/`"false"` answers. `locale::use_facet` builds these on
  first use — reported with Minecraft 1.17, which stopped on
  `use_facet requested an unsupported facet` during startup.
- `ftime(3)` fills `struct timeb` (`time`, `millitm`, minutes-west `timezone`,
  zero `dstflag`), reported with Geometry Jump stopping on the missing `_ftime`
  symbol.
- The `std::__1::locale` bundle around `name()`: `locale::classic()` returns the
  shared classic-locale object, `locale::global()` installs nothing and returns
  the previous global locale through `x8` sret, the `locale(const char*)` and
  `locale(const locale&, const char*, int)` constructors are accepted, and
  `operator==`/`operator!=` compare every emulated locale as the classic locale.
- Real GCD and POSIX counting semaphores: `dispatch_semaphore_create`/`_wait`/
  `_signal` and `dispatch_group_enter`/`_leave`/`_wait`/`_notify` block and wake
  through a proper counter + condvar (with the guest-wide lock released while
  waiting), and the POSIX `sem_init`/`sem_destroy`/`sem_wait`/`sem_trywait`/
  `sem_timedwait`/`sem_post`/`sem_getvalue` family is implemented over the same
  primitive (`sem_t` is a pointer on Darwin).
- Android-side `pthread_rwlock_*` (real bionic read-write locks) and
  `pthread_cond_timedwait_relative_np` (relative-deadline condvar waits).
- **Audio output**: PCM rendered by the guest's `AudioUnit`/AUGraph render
  callbacks (44.1 kHz stereo s16) is now streamed to an Android `AudioTrack`
  (USAGE_GAME) through a new `nativePullAudio` channel, so games can finally be
  heard. The ring is capped at ~0.5 s to keep latency bounded.
- **Soft keyboard**: `becomeFirstResponder`/`resignFirstResponder` on
  `UIView`/`UITextField`/`UITextView`/`UIControl` show and hide the Android
  IME over a hidden input field. Typed characters are delivered to the guest
  first responder through `UIKeyInput` (`insertText:`/`deleteBackward`), and
  emulated `UITextField`/`UITextView` also provide `text`/`setText:`/
  `hasText` with a backing text buffer.

### Changed

- Logging is a single three-state option: **Off / On (HLE call trace) / Verbose**,
  default **On**. The old Trace/Verbose switches are migrated automatically.
- The render scale now scales the UIKit/Metal framebuffers (the EAGL drawable);
  `UIScreen.scale` reports the device real scale again.
- Settings screen redesigned: graphics backend above the RAM limit, no
  self-explanatory subtitles, "ProMotion" display switch placed last, no
  redundant save button; the app-name bar, decorative dots, METAL/VK and
  ARM64 NCE badges and the About tab are gone.
- CI now publishes the debug APK as a direct download on the rolling
  `dev-latest` prerelease instead of a zip-wrapped workflow artifact.

### Fixed

- `__cxa_throw` reports the real thrown type again: the Itanium `type_info`
  layout is `{vptr @ +0, name pointer @ +8}`, but the name was read from
  offset 0, so C++ exceptions were announced as garbage such as
  `guest threw a C++ exception: øô`.
- `locale::use_facet` for an unknown `locale::facet` subclass (collate,
  time_get, wide-character facets, ...) returns an empty facet and logs which
  `id` symbol was requested instead of stopping the run, and the `num_put` /
  `num_get` / `numpunct<char>` ids are registered at distinct addresses —
  they shared one dummy object with `cout`/`cin`/`nothrow`, which made
  `use_facet` unable to tell them apart.
- System counter reads (`mrs xN, cntpct_el0` / `cntvct_el0` / `cntfrq_el0`) are
  now patched at load time like the TLS reads, and the SIGILL recovery emulates
  them as a backstop: many devices trap EL0 counter access, so guest code
  reading the ARM64 timers died with `SIGILL (Illegal Instruction)` — reported
  with Minecraft 1.17 (crash in `HttpClient` at `_HCHttpCallGetRequestUrl`,
  opcode `0xd53be020` = `mrs x0, cntpct_el0`). The counters report
  `CLOCK_MONOTONIC` nanoseconds at a 1 GHz emulated frequency, consistent with
  the `mach_absolute_time` HLE and with code that pairs the counter with
  `cntfrq_el0`.
- `abort()` now explains itself: the guest's last stderr lines are folded into
  the crash report, and `__cxa_throw` stops the run with the thrown
  `typeinfo`/object addresses instead of returning as if the throw had
  succeeded. Every game that aborted (Talking Tom, Hill Climb Racing, Bad
  Piggies, Minion Rush) reaches `abort()` right after printing the reason on
  stderr; that message was being thrown away.

- `_availability_version_check` and the compiler-rt entry points that call it
  (`__isPlatformVersionAtLeast`, `__isOSVersionAtLeast`,
  `__isPlatformOrVariantPlatformVersionAtLeast`) are implemented in
  `crates/i2d64-hle/src/availability.rs`. Swift's `#available` and Clang's
  `@available` / `__builtin_available` answer from the emulated OS version
  instead of stopping the run (reported with My Talking Tom, which crashed in
  AppLovinSDK before drawing a frame).
- `UIDevice.systemVersion`, `NSProcessInfo.operatingSystemVersion`,
  `-isOperatingSystemAtLeastVersion:` and `operatingSystemVersionString` all
  read `Settings::ios_version`, so an app cannot be told two different OS
  versions depending on how it asks.
- `_asl_set_filter` (and the rest of the Darwin ASL client API) is now a real
  implementation in `crates/i2d64-hle` instead of a missing symbol. Google
  Utilities calls it right after `asl_open`, so Firebase-initialising apps
  (reported with Subway Surfers 2014) used to stop in
  `GULLoggerInitializeASL`. Clients now carry a per-handle filter mask,
  `asl_log`/`asl_vlog` drop messages the mask filters out, and `asl_new`
  hands out distinct message handles.
- `-[NSObject conformsToProtocol:]` / `+[NSObject conformsToProtocol:]` and
  `class_conformsToProtocol` answer from real guest metadata: the loader now
  reads `class_ro_t.baseProtocols` for every `__objc_classlist` class, so
  `[FIRExperimentController conformsToProtocol:@protocol(FIRLibrary)]` is
  `YES` and Firebase no longer raises `NSInvalidArgumentException` during
  component registration. Protocol inheritance is followed too
  (`protocol_t.protocols`, six levels deep), so a class conforming to
  `P2 <SMAAdLoaderPlugin>` answers `YES` for the parent protocol and AppLovin's
  ad-loader scan stops skipping it.
- `protocol_getName` reads `protocol_t.mangledName` (offset 8) instead of the
  class name, and `protocol_conformsToProtocol` exists.
- `+[NSException raise:format:]`, `+raise:format:arguments:`,
  `exceptionWithName:reason:userInfo:`, `-raise`, `-name`, `-reason` and
  `-userInfo` are implemented: since the HLE has no Objective-C unwinder, a
  raise is reported through the log with its formatted reason instead of
  silently returning 0.
- `std::__1::locale::name()` (missing `__ZNKSt3__16locale4nameEv`, reported with
  Minecraft 1.17) now returns the classic-locale name `"C"` through the `x8`
  sret `std::string`. The auto-stub faked a 0 return and never wrote the sret
  slot, so the caller read a garbage string and failed its archive check with
  `Unrecognized compressed archive: {0}`.
- `dispatch_semaphore_wait`/`_signal` and `dispatch_group_wait` were no-ops that
  returned success immediately: games waiting for a render/audio thread on a GCD
  semaphore spun at full speed around an empty queue (stuck at 0 fps with 0 draw
  calls while still "running"). POSIX `sem_*` was missing entirely and got the
  same busy-loop from the auto-stub. They now block properly.
- `dispatch_time` resolves `DISPATCH_TIME_NOW` against the monotonic clock
  instead of adding to zero, so relative timer deadlines are real absolute
  deadlines and semaphore/group waits expire at the right time.
- The `numpunct<char>` member symbols were registered with wrong Itanium length
  prefixes (`11decimal_point`, `12thousands_sep`, `7grouping`, `8falsename`);
  they now use the correct manglings.

## [0.1.0] - 2026-12-06

### Added

- Workspace scaffold: `i2d64-core` (Mach-O parser, classic + chained dyld
  fixups, loader, guest memory, ABI), `i2d64-hle` (282-function HLE libc with
  xnu syscall dispatch), `i2d64-ipa` (std-only IPA/.app scanner),
  `i2d64-log`, `i2d64-android` JNI shell, and the `i2d64-inspect` CLI.
- Opt-in auto-stub mode for unimplemented HLE symbols (logged, counted,
  reported; off by default).
- GitHub Actions workflow building the arm64 Android APK.
