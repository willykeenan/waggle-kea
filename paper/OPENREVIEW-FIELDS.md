# OpenReview submission fields

Target venue: Transactions on Machine Learning Research (TMLR)

Submission state: author-approved submission package; not yet uploaded to OpenReview

## Public identity metadata

- Author: William Keenan
- Affiliation: Independent Researcher
- Correspondence: william@kestudios.dev
- LinkedIn: https://www.linkedin.com/in/william-keenan-a67833253

The author name, affiliation, email, and LinkedIn URL belong in the private OpenReview author record and later named public/camera-ready metadata. They must not appear in the double-blind PDF or anonymous reviewer supplement.

## Manuscript metadata

Title: Waggle and Kea: Improving Agent Handoffs in Multi-Agent Systems

Keywords: multi-agent communication; verifiable handoffs; decision sufficiency; selective prediction; robust optimization; abstention; reproducibility

Abstract:

> Multi-agent systems often hand off either a terse conclusion that is too weak to justify the next step or far more internal state than the receiver needs. We study a narrower alternative: a typed handoff that carries explicit lineage, can be independently checked, and refuses when its declared evidence is insufficient. Waggle constructs content-addressed coordination messages and partial decision certificates; Kea validates their structure, provenance links, and mathematical claims before a source-separated consumer receives a restricted projection. The main technical result is an integer-exact certificate for a frozen class-probability vector and finite cost policy. It reveals probabilities in a canonical order and proves that every possible allocation of the omitted mass yields the same unique minimum-expected-cost action. We report the complete experimental program rather than only its favorable endpoints. In an exploratory BANKING77 study, a word-plus-character classifier improved macro-F1 from 0.8915 to 0.9119; transporting its 3,050 train-disjoint test predictions through Waggle and Kea preserved every audited route, and 384/384 specified detectable mutations were rejected. In a prospectively frozen secondary analysis of 36,600 case--policy decisions, certificates revealing at most eight of 77 probabilities safely covered 95.66% of full-vector decisions with zero certified mismatches. However, the 6.65 percentage-point gain over a safe one-component control missed the frozen 10-point criterion, and an exact four-cost summary was smaller. A separate six-branch native-state pilot also failed its strongest efficiency comparison. These results support a checkable proof-and-refusal interface for one controlled classifier-to-decision setting. They do not show that arbitrary multi-agent systems improve, that the representation compresses state, that model predictions are correct, or that the implementation is deployment-ready.

Generative-AI disclosure:

> OpenAI Codex was used as a research and writing assistant for literature discovery, code inspection, LaTeX drafting, and editorial revision. No language model generated the experimental observations; every reported result is recomputed from the frozen evaluation package. William Keenan reviewed and remains responsible for the submitted content.

Artifact: `artifacts/waggle-kea-tmlr-anonymous-supplement.zip`

## Confirmed author facts

- Sole author: William Keenan
- Research status: independent; no company or institutional affiliation
- Correspondence and public profile: approved as listed above
- Funding: no external funding
- Disclosed role-based interest: creator and maintainer of Waggle and Kea

## Author attestation for the revised artifact

William personally approved artifact commit
`ed68efb6c3551b4bcd0e08473d3277f4a8831392` and confirmed that his competing
interests are none beyond being the creator and maintainer of Waggle and Kea.
Together with his earlier sole-author submission authorization, the confirmed
attestation is:

1. he has read and approves the exact revised artifact and sole-author listing;
2. he takes responsibility for the work's correctness, originality, and integrity;
3. he has no competing interests beyond the disclosed creator/maintainer role;
4. the public-dataset secondary analysis and its human-subjects/ethics representation are accurate;
5. he agrees to TMLR's current submission and CC BY 4.0 terms for the revision; and
6. he authorizes uploading these exact frozen artifacts through his OpenReview account.

The only remaining submission prerequisite is William's authenticated
OpenReview session. No claim of submission, peer review, acceptance, or
publication is valid until OpenReview supplies the corresponding external
record.
