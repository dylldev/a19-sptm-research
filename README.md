# A19 SPTM Research

Open, collaborative research into Apple's **Secure Page Table Monitor (SPTM)** and related
hardware protections (TXM, Memory Integrity Enforcement / MIE) on **A19-generation Apple
Silicon** (iPhone 17 line, iOS 27.x).

## Why this repo exists

As of late 2026, the public jailbreak community has a kernel read/write primitive for
iOS 27.0–27.2.1 (**Terminus**, from The Revealer Project), and a working SPTM bypass for
**A12/A13 only** (**Momentarius**). No public SPTM/MIE bypass exists yet for A18/A19 devices,
including the iPhone 17. This repo tracks and coordinates research toward one.

This is security research on our own hardware, in the open, so others can verify, challenge,
and build on the work. It is not a tool for breaking into someone else's device, and it is not
a piracy or malware project.

## Status

**Nothing works yet.** There is no exploit, no PoC, and no confirmed primitive beyond what's
already public (Terminus kernel R/W on A12–A13-era chips). This repo starts from zero.

| Stage | Status |
|---|---|
| Kernel read/write on A19 | ❌ not public |
| SPTM bypass on A19 | ❌ not public |
| TXM / MIE bypass on A19 | ❌ not public |
| Full jailbreak on iPhone 17 | ❌ not public |

## Scope / ground rules

- Target: your own device(s) only.
- No weaponized exploits aimed at other people's phones, no spyware, no credential theft.
- No piracy tooling.
- Document sources: what's confirmed by testing, what's derived from a public writeup, what's
  a guess. Don't present guesses as fact.
- Responsible handling: if someone finds something that looks exploitable in the wild (not just
  on a research device), flag it — don't post a weaponized one-click chain.

## What we actually need (free-first)

See [RESOURCES.md](RESOURCES.md) for the full breakdown of what's required, what's free, and
what's a paid convenience (not a requirement).

## How to contribute

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Background reading

See [RESOURCES.md](RESOURCES.md) — links to the SPTM/TXM architecture paper, the
ios-exploit-starterpack writeups, and the existing Terminus/Momentarius work.
