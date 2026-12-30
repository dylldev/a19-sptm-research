# Progress log

Running notes so work can continue across tools/sessions without losing context.
Append new entries at the top. Keep dead ends in here, not just wins.

---

## 2026-12-30

**Target device confirmed:**
- Model number: A3258
- Identifier: `iPhone18,3` ("iPhone 17", board `V57AP`, platform `t8150`, cpid `33104`, bdid `8`)
- Current build: iOS 27.2, build `24B119`

**Signing status (via api.ipsw.me, checked today):**
Only the two newest builds are currently signed by Apple:
- `24C101` — iOS 27.3.1 — signed
- `24C69` — iOS 27.3 — signed

Everything else, including our target build `24B119` (27.2) and `24B156` (27.2.1), is
**unsigned**. Do not update past 27.2 — there's no going back to it once Apple stops signing.

**Dead end: pulling the restore IPSW straight from Apple's CDN.**
`api.ipsw.me` still returns a URL on Apple's CDN for `24B119`
(`updates.cdn-apple.com/.../iPhone18,3_27.2_24B119_Restore.ipsw`), but requesting it returns:
```xml
<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>
```
Conclusion: once Apple stops signing a build, they pull the file from their CDN entirely, not
just the restore ticket. The URL from the API is stale/misleading for unsigned builds.

**Dead end: Apple Kernel Debug Kits (KDK).**
KDKs are a **macOS-only** mechanism for debugging kernel extensions on Mac. They don't exist
for iOS and aren't a path to an iPhone kernelcache. Don't go down this road again.

**Next things to try (not yet attempted):**
1. Third-party IPSW mirrors (not Apple's own CDN) that keep old/unsigned builds — needs
   checking which mirrors are trustworthy and whether they actually have `24B119` for
   `iPhone18,3` specifically (search results so far are inconsistent/unconfirmed).
2. Extracting the kernelcache directly off the physical device instead of from a downloaded
   IPSW. This sidesteps the signing problem entirely since the device already has the exact
   build installed. Requires figuring out what's actually readable off a non-jailbroken device
   without an existing exploit — likely a dead end until we have *some* primitive (this is
   somewhat circular: need kernelcache to find a bug, need a bug to read the kernelcache off
   device easily).
3. Check whether a public kernelcache for `24B119`/`iPhone18,3` has already been extracted and
   shared by someone else (the jailbreak community sometimes posts decrypted kernelcaches
   separately from full IPSWs, e.g. via theapplewiki or GitHub).

**Certs/signing note:** user has certificates purchased from third-party sites
(applep12.com, flarestore) described as resold/"won't get revoked" Apple Developer Enterprise
certs. Flagged to user that these are most likely leaked/stolen enterprise certs, not
legitimate resale — Apple doesn't sell enterprise certs through third parties, and the
repeated "need a new one" pattern matches Apple's fraud revocation cycle, not a vendor
feature. Not used in this research; not needed yet anyway (nothing to sign until there's a
PoC to run on-device).

---

## 2026-12-30 (update)

**Correction to the CDN dead-end note above:** my own `curl` request to the Apple CDN URL for
`24B119` returned `AccessDenied`, and so did a browser-pane fetch of the same URL. But the
user clicked the same ipsw.me-linked URL in their own real browser and it IS downloading
(12 GB file, in progress as of this entry). So "unsigned build removed from Apple's CDN
entirely" was **wrong** — it's still being served, at least intermittently/per-session. Don't
trust a single `AccessDenied` response as proof the file is gone; retry from a normal browser
session before concluding a build is unobtainable.

**Status:** waiting on the 12 GB download to finish in the user's own Downloads folder. Next
step once done: extract kernelcache from the real `24B119` IPSW and start SPTM/TXM analysis
on the actual unpatched build (better than the 27.3.1 fallback plan above, which can be
dropped).
