# Contributing

This is early-stage, no-results-yet research. Contributions that help most right now:

1. **Dead ends.** If you tried an approach and it didn't work, open an issue describing it
   anyway. Saving others from repeating a dead end is as valuable as a new lead.
2. **Reading notes.** Summaries of relevant disassembly, patent filings, or academic papers
   on SPTM/TXM/MIE, with citations.
3. **Tooling.** Small free/open-source scripts that make kernelcache or SPTM-related analysis
   easier (symbolication helpers, diffing tools between iOS builds, etc.).
4. **Device/build matrix data.** Confirmed iOS build numbers, chip revisions, and whether a
   known primitive (e.g. Terminus) applies.

## Ground rules

- Label every claim: confirmed-by-testing / derived-from-a-source (cite it) / assumption /
  unknown. Don't state a guess as fact.
- No code aimed at devices you don't own or control.
- No malware, spyware, or credential-theft code, even as a "proof of concept."
- Cite your sources for anything taken from someone else's research.

## How to submit

- Open an issue for discussion, dead ends, or a research question.
- Open a pull request for docs, notes, or free/open tooling.
- Use the issue templates under `.github/ISSUE_TEMPLATE/`.
