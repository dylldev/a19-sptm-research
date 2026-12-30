# What this research actually needs

Written with a **zero-budget** constraint in mind. Items marked **(paid)** are convenience,
not requirements — a free path exists for everything load-bearing.

## Hardware you need

- **An iPhone 17 (A19)** running iOS 27.0–27.2.1, kept **off** iOS 27.3+ (the window where
  Terminus/related bugs are reportedly patched). You can't research a patched bug.
- A Mac to run the toolchain. Any Mac that runs a reasonably current Xcode works — doesn't
  need to be new.
- A second, disposable or low-value test device is strongly preferred over your daily phone —
  kernel research can soft-brick or force restores.

## Software — all free

- **Xcode + command-line tools** — free from Apple, no paid developer account needed for local
  builds/signing with a personal Apple ID (7-day signing limit instead of 1 year, but fine for
  research iteration).
- **Theos** — free, open-source build system for tweaks/kernel extensions.
- **Frida** — free dynamic instrumentation toolkit, works over USB on a jailbroken or
  partially-exploited device.
- **Ghidra** — free, NSA-released disassembler/decompiler. (IDA Pro is the paid alternative —
  not required.)
- **checkra1n / palera1n docs, ios-exploit-starterpack** — free public write-ups and reference
  material on bootrom and kernel exploitation technique.
- **Apple's public IPSW files** — free downloads (ipsw.me, theapplewiki.com) that give you the
  exact kernelcache and firmware for a given iOS build, needed for offline analysis without
  touching your live device every time.
- **kfd / symbolication tools, class-dump, jtool2 (free tier)** — free utilities for pulling
  structure and symbol info out of the kernelcache.

## Optional, costs money, not required to start

- **Apple Developer Program ($99/yr)** — only matters if you want 1-year app signing instead of
  7-day, or want to distribute something beyond your own devices. Skip it for now.
- **Corellium** — paid virtual iOS devices for safer fuzzing without risking real hardware.
  Useful, not necessary — real-device research is how Terminus and Momentarius were done.
- **IDA Pro** — paid, nicer than Ghidra for some workflows, not required.

## Knowledge you need (or need to build as you go)

- The SPTM/TXM architecture itself: start with the public academic paper *"Modern iOS Security
  Features — A Deep Dive into SPTM, TXM, and Exclaves"* (arXiv:2510.09272) — this is the best
  free technical description of what you're actually trying to bypass.
- The existing Terminus + Momentarius work (The Revealer Project) — read their public
  disclosure for the kernel R/W technique and the A12/A13 SPTM bypass approach; even though it
  doesn't cover A19, the *method* (not the bug) often carries over.
- `ios-exploit-starterpack` (34306.github.io) — general modern-iOS exploitation primer, SPTM/TXM
  section specifically.

## The actual bottleneck

Hardware and tools are not the hard part here — they're all free or already in your hands.
The hard part is finding an actual memory-safety or logic bug in SPTM/TXM/MIE on A19 that
nobody's published yet. That's original vulnerability research: it takes time, a lot of
reading disassembly, and usually several dead ends before (if ever) something pans out. No
tool substitutes for that.
