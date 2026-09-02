from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "paper" / "artifacts" / "waggle-kea-tmlr-anonymous-supplement.zip"

COPY_DIRS = (
    "bin",
    "examples",
    "src",
    "tests",
    "scripts",
    "benchmarks/banking77",
    "benchmarks/decision-sufficiency",
    "research",
)
COPY_FILES = ("LICENSE", "package-lock.json", "tsconfig.json")

EXCLUDED_NAMES = {
    ".DS_Store",
    ".venv",
    "node_modules",
    "dist",
    "local-v1",
    "cache",
    "verify-decision-freeze.mjs",
}

IDENTITY_REPLACEMENTS = {
    "William Keenan": "Anonymous Author",
    "william@kestudios.dev": "anonymous@example.invalid",
    "https://www.linkedin.com/in/william-keenan-a67833253": "https://example.invalid/anonymous-author",
    "https://github.com/willykeenan/waggle-kea#readme": "https://example.invalid/anonymous/waggle-kea",
    "git+https://github.com/willykeenan/waggle-kea.git": "https://example.invalid/anonymous/waggle-kea.git",
    "https://github.com/willykeenan/waggle-kea/issues": "https://example.invalid/anonymous/waggle-kea/issues",
    "https://github.com/willykeenan/waggle-kea": "https://example.invalid/anonymous/waggle-kea",
    "willykeenan": "anonymous-author",
    "K&E Studios LLC": "Anonymous institution",
    "K\\&E Studios LLC": "Anonymous institution",
}

TEXT_SUFFIXES = {
    ".cjs",
    ".cff",
    ".csv",
    ".json",
    ".jsonl",
    ".js",
    ".md",
    ".mjs",
    ".py",
    ".sh",
    ".ts",
    ".txt",
    ".yaml",
    ".yml",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def excluded(relative: Path) -> bool:
    if any(part in EXCLUDED_NAMES for part in relative.parts):
        return True
    if relative.parts[:3] == ("benchmarks", "decision-sufficiency", "results"):
        return (
            len(relative.parts) >= 4
            and relative.parts[3] != "reference-v1"
            and relative.name != "TRIAL.json"
        )
    if relative.name.startswith("FREEZE"):
        return True
    return False


def copy_anonymized(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.suffix.lower() in TEXT_SUFFIXES or source.name in {"LICENSE", "package-lock.json"}:
        text = source.read_text(encoding="utf-8")
        for original, replacement in IDENTITY_REPLACEMENTS.items():
            text = text.replace(original, replacement)
        destination.write_text(text, encoding="utf-8")
    else:
        shutil.copyfile(source, destination)


def write_package_json(stage: Path) -> None:
    source = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    source["author"] = "Anonymous Author"
    source.pop("homepage", None)
    source.pop("repository", None)
    source.pop("bugs", None)
    source["scripts"] = {
        "typecheck": "tsc -p tsconfig.json --noEmit",
        "test": "tsx --test tests/*.test.ts",
        "build": "tsc -p tsconfig.json",
        "verify:banking77": "node scripts/verify-banking77-benchmark.mjs",
        "verify:decision": (
            "node scripts/verify-decision-sufficiency.mjs --self-test && "
            "node scripts/verify-decision-sufficiency.mjs --results "
            "benchmarks/decision-sufficiency/results/reference-v1 && "
            "node scripts/verify-decision-consumer.mjs --results "
            "benchmarks/decision-sufficiency/results/reference-v1"
        ),
        "verify:research": "node research/verify.mjs",
        "verify:paper": "npm run typecheck && npm run test && npm run build && npm run verify:banking77 && npm run verify:decision && npm run verify:research",
        "benchmark:decision": "node scripts/run-decision-sufficiency.mjs",
    }
    (stage / "package.json").write_text(
        json.dumps(source, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def rewrite_result_checksums(stage: Path, relative: str) -> None:
    directory = stage / relative
    names = sorted(path.name for path in directory.iterdir() if path.is_file() and path.name != "SHA256SUMS")
    body = "".join(f"{sha256(directory / name)}  {name}\n" for name in names)
    (directory / "SHA256SUMS").write_text(body, encoding="utf-8")


def rewrite_research_checksums(stage: Path) -> None:
    directory = stage / "research"
    members = sorted(
        path for path in directory.rglob("*")
        if path.is_file() and path.name != "SHA256SUMS"
    )
    body = "".join(
        f"{sha256(path)} *research/{path.relative_to(directory).as_posix()}\n"
        for path in members
    )
    (directory / "SHA256SUMS").write_text(body, encoding="utf-8")


def write_readme(stage: Path) -> None:
    (stage / "README.md").write_text(
        """# Anonymous Waggle--Kea TMLR supplement

This archive contains the code and frozen reference evidence supporting the anonymous manuscript. Author-identifying metadata, Git history, historical release ledgers, and public-repository links are omitted or replaced solely for double-blind review. The protocol implementation, classifier evidence, certificate logic, frozen configuration, probability vectors, 36,600 decision rows, evaluation metrics, policies, attacks, failed-trial records, consumer evidence, and bounded native-state aggregate are otherwise preserved.

## Verify the committed evidence

```bash
npm ci
npm run verify:paper
```

The decision verifier is separately implemented and imports neither production certificate module. It recomputes policies, certificates, controls, metrics, clustered intervals, content identifiers, byte counts, tamper outcomes, and the frozen primary verdict. The research verifier checks the released native-state aggregate and its explicit negative claims; the raw native state and complete execution corpus are not included and no independent replication is claimed. The named repository and original immutable release lineage will be disclosed in the camera-ready version.

## Re-run the decision experiment

After the pinned BANKING77 source cache has been acquired once:

```bash
npm run benchmark:decision
npm run benchmark:decision -- --offline
```

Normal benchmark output is written to an ignored local directory and compared with the committed reference package.
""",
        encoding="utf-8",
    )
    (stage / "ANONYMIZATION.md").write_text(
        """# Double-blind transformation

The source release contains author identity in package metadata, protocol headings, generated run receipts, and historical freeze ledgers. This review archive replaces those identity strings with anonymous placeholders and omits the historical ledgers because changing their author field would invalidate their original byte-level custody chain. Scientific configuration, source-vector and decision content, outcome metrics, policy definitions, and attack results are not altered. Result-directory checksum manifests are regenerated only because the `author` field in `run.json` is redacted.
""",
        encoding="utf-8",
    )


def write_manifest(stage: Path) -> None:
    manifest_path = stage / "ARTIFACT_MANIFEST.sha256"
    members = sorted(
        path for path in stage.rglob("*") if path.is_file() and path != manifest_path
    )
    manifest_path.write_text(
        "".join(f"{sha256(path)}  {path.relative_to(stage).as_posix()}\n" for path in members),
        encoding="utf-8",
    )


def assert_anonymous(stage: Path) -> None:
    forbidden = (
        "William Keenan",
        "william@kestudios.dev",
        "willykeenan",
        "K&E Studios LLC",
        "william-keenan-a67833253",
    )
    violations: list[str] = []
    for path in sorted(stage.rglob("*")):
        if not path.is_file() or path.suffix == ".gz":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in forbidden:
            if token.lower() in text.lower():
                violations.append(f"{path.relative_to(stage)} contains {token}")
    if violations:
        raise RuntimeError("Anonymous supplement leak:\n" + "\n".join(violations))


def build() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="waggle-kea-anonymous-") as temporary:
        stage = Path(temporary) / "waggle-kea-anonymous-supplement"
        stage.mkdir()

        for relative in COPY_FILES:
            copy_anonymized(ROOT / relative, stage / relative)
        for directory_name in COPY_DIRS:
            source_directory = ROOT / directory_name
            for source in sorted(source_directory.rglob("*")):
                if not source.is_file():
                    continue
                relative = source.relative_to(ROOT)
                if excluded(relative):
                    continue
                copy_anonymized(source, stage / relative)

        write_package_json(stage)
        write_readme(stage)
        rewrite_result_checksums(stage, "benchmarks/banking77/results/reference-v1")
        rewrite_result_checksums(stage, "benchmarks/decision-sufficiency/results/reference-v1")
        rewrite_research_checksums(stage)
        assert_anonymous(stage)
        write_manifest(stage)

        if OUTPUT.exists():
            OUTPUT.unlink()
        with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for path in sorted(stage.rglob("*")):
                if not path.is_file():
                    continue
                relative = Path(stage.name) / path.relative_to(stage)
                info = zipfile.ZipInfo(relative.as_posix(), date_time=(2026, 9, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o100644 << 16
                archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)

    print(json.dumps({"output": str(OUTPUT), "sha256": sha256(OUTPUT), "bytes": OUTPUT.stat().st_size}))


if __name__ == "__main__":
    build()
