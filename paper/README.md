# Peer-review publication package

This directory contains two builds of the same manuscript:

- `tmlr_submission.pdf`: anonymous, reviewer-facing TMLR submission;
- `preprint.pdf`: named public preprint under William Keenan, including his correspondence email and LinkedIn profile;
- `OPENREVIEW-FIELDS.md`: prepared title, abstract, keywords, identity metadata, AI-use disclosure, and the personal-attestation gate;
- `artifacts/waggle-kea-tmlr-anonymous-supplement.zip`: deterministic, identity-scrubbed reviewer artifact with frozen evidence and clean-room verification scripts.

The manuscript reports the frozen v0.3 decision-sufficiency result, including the failed primary gate and the compact-control result. It must not be described as accepted, peer reviewed, or published until the corresponding venue state exists.

## Build

```bash
python3 generate_coverage_figure.py
tectonic tmlr_submission.tex
tectonic preprint.tex
```

The official TMLR style assets (`tmlr.sty`, `tmlr.bst`, and `fancyhdr.sty`) are vendored from `JmlrOrg/tmlr-style-file` under its Apache-2.0 license. `STYLE-SOURCE.md` records the exact source commit and checksums.

## Submission truth

The double-blind PDF and supplement contain no author identity, correspondence address, LinkedIn profile, or named repository link. The public preprint names William Keenan and K&E Studios LLC and includes `william@kestudios.dev` and `linkedin.com/in/william-keenan-a67833253`. Submission still requires an active OpenReview profile and William's personal authorship and integrity attestations. Editorial acceptance cannot be guaranteed or self-issued.
