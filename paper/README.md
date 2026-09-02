# Peer-review publication package

This directory contains two builds of the same manuscript:

- `tmlr_submission.pdf`: anonymous, reviewer-facing TMLR submission;
- `preprint.pdf`: named public preprint under William Keenan as an independent researcher, including his correspondence email and LinkedIn profile;
- `OPENREVIEW-FIELDS.md`: prepared title, abstract, keywords, identity metadata, AI-use disclosure, and the personal-attestation gate;
- `artifacts/waggle-kea-tmlr-anonymous-supplement.zip`: deterministic, identity-scrubbed reviewer artifact with frozen evidence and clean-room verification scripts.

The manuscript reports the complete public Waggle/Kea experimental program: typed protocol and replay boundaries, the exploratory BANKING77 classifier and transport study, the prospectively frozen v0.3 decision-sufficiency study, preserved failed freezes, and the bounded native-state pilot. Positive, negative, exploratory, and non-reproducible evidence are labeled separately. It must not be described as accepted, peer reviewed, or published until the corresponding venue state exists.

## Build

```bash
python3 generate_coverage_figure.py
tectonic tmlr_submission.tex
tectonic preprint.tex
```

The official TMLR style assets (`tmlr.sty`, `tmlr.bst`, and `fancyhdr.sty`) are vendored from `JmlrOrg/tmlr-style-file` under its Apache-2.0 license. `STYLE-SOURCE.md` records the exact source commit and checksums.

## Submission truth

The double-blind PDF and supplement contain no author identity, correspondence address, LinkedIn profile, or named repository link. The public preprint names William Keenan as an independent researcher and includes `william@kestudios.dev` and `linkedin.com/in/william-keenan-a67833253`. The work received no external funding. Submission still requires an active OpenReview profile, William's approval of the exact revised commit, and his complete competing-interests declaration. Editorial acceptance cannot be guaranteed or self-issued.
