"""End-to-end release contract using invented records, not patient data."""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from main import run_pipeline

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "release_synthetic"


def output_digest(directory: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted((directory / "sanitized").rglob("*")) + [directory / "records.jsonl"]:
        if path.is_file():
            digest.update(path.relative_to(directory).as_posix().encode() + b"\0")
            digest.update(path.read_bytes())
    return digest.hexdigest()


def test_synthetic_release_contract(tmp_path, monkeypatch):
    source = tmp_path / "synthetic"
    shutil.copytree(FIXTURE, source)
    monkeypatch.setenv("RAKSHA_SECRET", "release-fixture-public-not-for-production")
    outputs = [tmp_path / "first", tmp_path / "repeat"]
    for output in outputs:
        assert run_pipeline(source, output, ROOT / "config" / "policy.yaml") == 0
        report = json.loads((output / "report.json").read_text(encoding="utf-8"))
        counts = report["counts"]
        assert counts["files_sanitized"] == 3
        assert counts["files_quarantined"] == 1

        texts = "\n".join(
            p.read_text(encoding="utf-8")
            for p in (output / "sanitized").rglob("*") if p.is_file()
        )
        for raw in ("Demo Alpha", "Demo Beta", "alpha@example.invalid",
                    "beta@example.invalid", "UHID-DEMO-ALPHA", "UHID-DEMO-BETA", "डेमो अल्फा"):
            assert raw not in texts
        for clinical in ("Malaria", "Asthma", "Paracetamol 500 mg",
                         "Salbutamol 2 mg", "Hb 13.2 g/dL", "118/76", "99%"):
            assert clinical in texts

        records = [json.loads(line) for line in
                   (output / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        by_location = {(item["file"], item["loc"]): item["patient"] for item in records}
        first = by_location["sanitized/visits.csv", "row:0"]
        second = by_location["sanitized/visits.csv", "row:1"]
        assert first and second and first != second
        assert by_location["sanitized/patient.json", "doc"] == first
        assert by_location["sanitized/note.txt", "doc"] == first
    assert output_digest(outputs[0]) == output_digest(outputs[1])
