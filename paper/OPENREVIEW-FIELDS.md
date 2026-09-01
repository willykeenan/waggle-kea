# OpenReview submission fields

Target venue: Transactions on Machine Learning Research (TMLR)

Submission state: prepared locally; not submitted

## Public identity metadata

- Author: William Keenan
- Affiliation: K&E Studios LLC, New York, NY, USA
- Correspondence: william@kestudios.dev
- LinkedIn: https://www.linkedin.com/in/william-keenan-a67833253

The author name, affiliation, email, and LinkedIn URL belong in the private OpenReview author record and later named public/camera-ready metadata. They must not appear in the double-blind PDF or anonymous reviewer supplement.

## Manuscript metadata

Title: Waggle–Kea: Exact Certificates from Partial Probability Vectors

Keywords: selective prediction; decision sufficiency; proof-carrying interfaces; robust optimization; abstention; reproducibility

Abstract:

> Prediction services commonly expose either a top label or an entire class-probability vector, even when a downstream system only needs to choose among a small set of actions. We study a narrower interface question: how much of a frozen multiclass probability vector must be revealed before a separate consumer can prove that every allocation of the omitted mass yields the same minimum-expected-cost action? We introduce an integer-exact certificate that reveals probabilities in a fixed order, derives tight pairwise lower bounds over the residual probability simplex, and abstains unless one action is uniquely optimal for all completions. A separate verifier reconstructs the canonical certificate from the full source vector; a restricted consumer receives only the verified projection. In a prospectively frozen secondary analysis of 3,050 train-disjoint BANKING77 cases, 12 output-blind four-action policies, and 36,600 decisions, certificates with at most eight of 77 probabilities safely covered 95.66% of full-vector decisions with zero certified mismatches. However, the 6.65 percentage-point gain over a safe one-component control missed the frozen 10-point criterion, and an exact four-cost summary was smaller. We therefore retain the frozen null. The result supports the certificate's narrow value as a checkable all-completions proof and refusal boundary, not as evidence of compression, model quality, or deployment readiness.

Generative-AI disclosure:

> OpenAI Codex was used as a research and writing assistant for literature discovery, code inspection, LaTeX drafting, and editorial revision. No language model generated the experimental observations; every reported result is recomputed from the frozen evaluation package. William Keenan reviewed and remains responsible for the submitted content.

Artifact: `artifacts/waggle-kea-tmlr-anonymous-supplement.zip`

## Personal attestations still required

These cannot be inferred or signed by an agent. Before the exact external submission, William must personally confirm:

1. he has read and approves the final manuscript and sole-author listing;
2. he takes responsibility for the work's correctness, originality, and integrity;
3. the affiliation, correspondence email, and LinkedIn profile above may be used;
4. all funding and competing interests are fully disclosed (the actual disclosure is still pending his confirmation);
5. the public-dataset secondary analysis and its human-subjects/ethics representation are accurate;
6. he agrees to TMLR's current submission and CC BY 4.0 terms; and
7. he authorizes uploading these exact frozen artifacts through his OpenReview account.

No claim of submission, peer review, acceptance, or publication is valid until OpenReview supplies the corresponding external record.
