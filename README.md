# Waggle + Kea

[![CI](https://github.com/willykeenan/waggle-kea/actions/workflows/ci.yml/badge.svg)](https://github.com/willykeenan/waggle-kea/actions/workflows/ci.yml)
[![BANKING77 benchmark](https://github.com/willykeenan/waggle-kea/actions/workflows/benchmark.yml/badge.svg)](https://github.com/willykeenan/waggle-kea/actions/workflows/benchmark.yml)
[![CodeQL](https://github.com/willykeenan/waggle-kea/actions/workflows/codeql.yml/badge.svg)](https://github.com/willykeenan/waggle-kea/actions/workflows/codeql.yml)


![Safe coverage by the number of revealed probabilities k, against the frozen 90% gate](paper/coverage_by_k.png)

<sub>Safe coverage rises from 89% at k=1 to about 95.7% at k=8. The preregistered gate needed a 10-point gain over k=1, so the v0.3 hypothesis was not confirmed (see Results).</sub>
## Download Waggle + Kea

Download the verified GitHub package from the
[latest release](https://github.com/willykeenan/waggle-kea/releases/latest), or
install the release archive directly with Node.js 22 or newer:

```bash
npm install https://github.com/willykeenan/waggle-kea/releases/download/v0.3.0-download.1/waggle-kea-0.3.0.tgz
```

The release includes the installable TypeScript/JavaScript package and CLI,
the named research paper, the anonymous reproducibility supplement, and a
SHA-256 checksum file. GitHub also provides source-code ZIP and tar.gz archives
on the release page. This package is distributed through GitHub Releases; it is
not published to the npm registry. The download-bundle tag leaves the
experiment-frozen `v0.3.0` package manifest unchanged.

After installation, import the APIs from `waggle-kea`, `waggle-kea/waggle`, or
`waggle-kea/kea`. The `kea` command exposes the deterministic local evaluator:

```bash
npx kea evaluate
```

## Research paper

**Waggle and Kea: Improving Agent Handoffs in Multi-Agent Systems**

The paper explains the core idea in plain language and then gives the complete
research record: typed protocol and replay design, the exploratory BANKING77
classifier and transport study, 384 specified fault injections, the exact
all-completions certificate, six preserved experimental freezes, the failed
primary improvement gate, the stronger compact control, and the bounded
native-state pilot. Read the [named preprint](paper/preprint.pdf), inspect the
[anonymous TMLR manuscript](paper/tmlr_submission.pdf), or reproduce the
evidence with the [reviewer supplement](paper/README.md).

Status: prepared for TMLR submission; not yet submitted, peer reviewed,
accepted, or published by a venue.

## Verifiable handoffs between AI systems

AI systems usually hand work to one another in one of two ways: they send a
natural-language explanation, or they pass opaque machine state. Prose is easy
to read but can be repetitive and imprecise. Opaque state may preserve more
information, but it is difficult to inspect or trust.

Waggle + Kea explores a third option: a typed handoff with an independent
checker.

- **Waggle is the handoff.** It packages what changed, what evidence supports
  it, what remains uncertain, and where the message belongs in the causal
  history.
- **Kea is the checker.** It independently verifies the handoff, records a
  replayable history, and either qualifies the result or refuses it.
- **The receiving system continues only after qualification.** An incomplete,
  ambiguous, malformed, or altered handoff fails closed. A decoded message is
  never permission to act.

The project's central research question is:

> **How little information can one AI system pass to another while still
> proving that the receiving system's decision will not change?**

```mermaid
flowchart LR
    A["AI system A"] -->|"Waggle handoff"| K["Kea verification"]
    K -->|"qualified"| B["AI system B continues"]
    K -->|"ambiguous or invalid"| R["Refuse"]
```

## A 30-second example

Suppose one model analyzes a banking request across 77 possible intents and a
second system must decide what happens next. Sending only the model's top label
can be unsafe; in the public benchmark, that shortcut produced 421 wrong
decisions under the tested cost policies.

Waggle can instead reveal part of the prediction plus a checkable certificate.
Kea asks whether **any valid arrangement of the omitted probability mass could
change the chosen action**. If the answer is no, Kea qualifies the handoff. If
the answer is yes, the consumer returns `insufficient_confidence` rather than
guessing.

That experiment qualified 35,013 of 36,600 held-out decisions (95.66%) with
zero qualified-decision mismatches. The result is bounded to one frozen model,
dataset, and policy family.

## Can I download this and make my AI smarter?

You can clone and run the source-first reference implementation yourself, but
**it does not make an underlying model more intelligent**. It does not change
model weights, add knowledge, enlarge a context window, or improve raw
reasoning ability.

What it can do is make an AI *system* more dependable: preserve handoff
lineage, detect specified corruption, prove when partial information is enough
for a particular decision, and refuse when it is not. The repository provides
working TypeScript APIs, a CLI, a local viewer, reproducible benchmarks, and a
fresh restricted consumer process for testing those boundaries.

The current evidence does **not** establish faster agents, lower token or
credit use, semantic compression, universal cross-model communication, or
greater end-to-end agent intelligence. In the v0.3 study, a simpler informed
summary was smaller than the complete certificate.

## What is in this repository?

| Layer | Purpose |
| --- | --- |
| Waggle protocol | Typed, content-addressed coordination messages with explicit identity, references, uncertainty, and causal lineage |
| Kea verifier | Independent validation, qualification or refusal, deterministic interpretation, and hash-chained replay |
| Reference consumer | A separate process that receives only Kea-qualified output and cannot silently recover omitted source state |
| BANKING77 study | A reproducible classification and uncertainty benchmark used to exercise audited routing |
| Decision-sufficiency study | A preregistered test of when a partial prediction can safely preserve a downstream action |

The benchmarks are evidence for the handoff system; they are not the identity
of the project.

## What the evidence says

| Evaluation | Result | Boundary |
| --- | --- | --- |
| Primary ML comparison | Macro-F1 `0.8915 → 0.9119`; paired delta `+0.0203`, 95% bootstrap interval `[+0.0140, +0.0274]` | Exploratory, test-informed design; not confirmatory |
| Data controls | 3,050 unique, unambiguous test cases after removing 25 normalized train/test overlaps | Official BANKING77 data; no private institutional or customer data |
| Negative control | Shuffled-label macro-F1 `0.0095` | Passed the frozen `≤ 0.05` leakage tripwire |
| Typo stress | Candidate macro-F1 `0.8565`; word-only `0.7728` | One deterministic synthetic deletion, not natural-noise validation |
| Audited handoff | 3,050/3,050 routes agreed; 0 clean rejections; 0 authority grants | Exact routing parity is not a model-quality claim |
| Fault suite | 384/384 specified detectable mutations rejected; 0 false accepts | Finite suite, not adversarial-security validation |
| Certified partial handoff | Safe continuation on `35,013/36,600` (`95.66%`) non-tied decisions with 0 action mismatches | Prospective secondary analysis; one frozen classifier, dataset, and synthetic policy family |
| Preregistered v0.3 verdict | Coverage gain over safe `k=1`: `+6.65` percentage points, 95% case-bootstrap interval `[+5.86, +7.45]` | `H0_RETAINED`: missed the frozen `+10`-point gate |
| Strong compact control | Median expected-cost summary `390` bytes; certificate `680` bytes; full vector `491.5` bytes | No encoding, compression, token, cost, or overall-efficiency advantage |

The complete result includes all five fixed seeds, 2,000 paired bootstrap
draws, accuracy, top-3 accuracy, log loss, multiclass Brier score, 15-bin ECE,
risk–coverage curves, all 77 per-intent scores, a shuffled-label control, and
text-free case-level predictions. See
[`benchmarks/banking77/`](benchmarks/banking77/README.md).

## Certified task-sufficient handoffs

Given a frozen probability vector and a four-action cost policy, Waggle reveals
the largest probabilities one at a time. For each candidate action it includes
an integer-exact lower bound that assigns all omitted mass to the worst possible
omitted label. Kea independently reconstructs that bound and qualifies the
handoff only when the chosen action remains the unique optimum for **every**
valid completion. Otherwise the consumer returns `insufficient_confidence`.

```mermaid
flowchart LR
    V["Frozen 77-class vector"] --> P["Waggle partial certificate"]
    V --> K["Kea independent verification"]
    P --> K
    K -->|qualified projection only| C["Restricted consumer"]
    K -->|unresolved or invalid| R["Refuse"]
```

The v0.3 study evaluated 3,050 BANKING77 cases under 12 deterministic,
output-blind four-action policies. It found exact action parity for every
qualified handoff and caught 421 decisions where naive top-1 was not enough.
It also rejected the primary hypothesis because adaptive coverage improved
over a safe one-component certificate by only 6.65 points, below the frozen
10-point threshold. See the [result report](benchmarks/decision-sufficiency/RESULT.md)
and [preregistered protocol](benchmarks/decision-sufficiency/PROTOCOL.md).

## Reproduce

Requires Node.js 22 or 24. The fast path validates the implementation, coverage
gates, committed ML evidence, research checksums, dependency audit, and packed
consumer interface:

```bash
npm ci
npm run reproduce
```

To retrain the matched classifiers and generate a fresh local result:

```bash
npm run benchmark:banking77
npm run benchmark:decision-sufficiency
```

The first benchmark run creates an ignored Python environment, installs the
pinned scientific stack, and downloads three digest-verified files from the
pinned official BANKING77 commit. Generated results go to an ignored local
directory, so reproduction does not rewrite the committed reference.

## Evaluation design

```mermaid
flowchart LR
    A[Pinned BANKING77 source] --> B[Normalize only for duplicate audit]
    B --> C[Remove ambiguous and train-overlap groups]
    C --> D1[Word TF-IDF + SGD]
    C --> D2[Word + character TF-IDF + matched SGD]
    D1 --> E[Paired metrics and bootstrap]
    D2 --> E
    D2 --> F[Frozen text-free predictions]
    F --> G1[Direct record]
    F --> G2[Canonical JSON]
    F --> G3[Waggle packet]
    G3 --> H[Kea qualification and atomic ledger]
    G1 --> I[Compare routes]
    G2 --> I
    H --> I
    I --> J[Human-review boundary; no authority]
```

The primary comparison changes only the feature representation: word
unigrams/bigrams versus the same word features plus character-boundary
3–5-grams. Both use the same seeded log-loss SGD configuration. The design is
explicitly exploratory because aggregate test performance informed the first
public protocol.

## Protocol and failure behavior

Waggle v0 uses canonical JSON, SHA-256 content identity, symbolic tokens, and
closed-world runtime schemas. Kea treats decoded output as an inspectable
artifact rather than permission to act.

| Boundary | Behavior |
| --- | --- |
| Unknown fields or invalid symbolic values | Rejected before ledger mutation |
| Payload hash or byte-count mismatch | Rejected before decoding |
| Reused message ID or idempotency-key collision | Exact retry replays; altered content fails closed |
| Missing, duplicate, self, or cross-mission causal parent | Rejected |
| Message/interpretation persistence | Committed as one guarded atomic ledger batch |
| Deterministic decoder mismatch | Rejected; decoder-reported parity is diagnostic only |
| Policy verification | Explicitly `not-evaluated` unless an independent check ran |
| HTTP boundary | Typed safe errors, strict limits, read-only by default, opt-in fixture writes |
| Authority | `authorityGranted` is always `false`; tests execute zero effects |

Content hashes and hash chaining detect accidental or retrospective mutation;
they do not authenticate a permitted writer. The benchmark includes a fully
rehashed forged-payload control and correctly records that limitation as
undetected without a separate trust root.

## Use the reference implementation

This is a source-first GitHub release, not a published npm package.

```bash
npm run demo
npm run kea -- evaluate
npm run kea -- serve --port 7462
```

Fixture writes are disabled by default. The local viewer exposes health,
registry, message-list, replay, and deterministic-evaluation routes. Restart
with `--allow-fixtures` only when deliberately exercising sanitized local
fixture writes.

```ts
import {
  createWaggleV0FixtureKea,
  createWaggleV0Message,
  type WaggleV0Packet,
} from "waggle-kea";

const packet: WaggleV0Packet = {
  protocol: "waggle.v0",
  messageClass: "state-delta",
  intent: "propose",
  operation: "case.review",
  references: {
    context: ["context_case_17"],
    artifacts: ["artifact_summary_17"],
    evidence: ["evidence_policy_4"],
  },
  delta: { status: "review_required", confidenceBand: "low" },
};

const message = createWaggleV0Message({
  missionId: "mission_client_case",
  workNodeId: "work_triage",
  senderAgentId: "agent_analysis",
  receiverActorIds: ["human_reviewer"],
  contextPackId: "context_case_17",
  packet,
});

const { service } = createWaggleV0FixtureKea();
const result = service.ingest(message);
console.log(result.interpretation.disposition); // verified
console.log(result.interpretation.authorityGranted); // false
```

## Repository map

| Path | Purpose |
| --- | --- |
| [`benchmarks/banking77/`](benchmarks/banking77/README.md) | Reproducible classifier, protocol, controls, reference results, and audited handoff |
| [`benchmarks/decision-sufficiency/`](benchmarks/decision-sufficiency/README.md) | Preregistered certificate theorem, matched controls, full reference evidence, and independent verifier |
| `src/waggle/` | Typed packets, validation, encoding, composition, and message construction |
| `src/kea/` | Registry, qualification service, atomic replay ledger, CLI, API, and viewer |
| `tests/` | Protocol-integrity, HTTP-boundary, benchmark-evidence, and failure-mode tests |
| [`research/`](research/README.md) | Separate bounded native-prefix pilot, negative result, and claim ledger |
| `scripts/` | Evidence verification and clean package-consumer smoke tests |

## Limits and non-claims

The public BANKING77 result does not establish performance on private customer
data, production routing quality, customer benefit, demographic fairness,
accessibility, regulatory compliance, cross-domain generalization, or natural
noise robustness. The protocol is fixture-only and is not an authorization or
production-security boundary.

The separate native-prefix pilot in [`research/`](research/README.md) reports
one model/hardware run that beat repeated full-text reconstruction but did not
beat the stronger cached-prefix or warmed fresh-native controls. It does not
establish a universal agent language, cross-model compatibility, or token,
cost, latency, memory, energy, or overall-efficiency savings.

The decision-sufficiency result is also bounded. It proves a robust action only
for a frozen finite cost policy and omitted-mass simplex. It does not prove a
globally minimum message, semantic compression, privacy, cross-model or
cross-domain generalization, or a universal agent communication language. Its
preregistered primary hypothesis was rejected, and the strongest compact
informed control was smaller than the certificate.

## License and citation

Code is MIT licensed. Research text is CC BY 4.0. BANKING77 attribution and its
CC BY 4.0 source license are recorded in
[`THIRD_PARTY_NOTICES.md`](benchmarks/banking77/THIRD_PARTY_NOTICES.md).
Citation metadata is provided in [`CITATION.cff`](CITATION.cff).
