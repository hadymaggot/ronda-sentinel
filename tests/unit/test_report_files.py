"""Unit tests for the report file naming convention (report_files.py)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import report_files as RFN  # noqa: E402


def test_prefix_order_and_slug():
    assert RFN.prefix({"report": {"file_prefix": "ACME Shop"}, "name": "x"}) == "acme-shop"
    assert RFN.prefix({"name": "Demo App (staging)"}) == "demo-app-staging"
    assert RFN.prefix({}, Path("projects/shop-api")) == "shop-api"
    assert RFN.prefix(None, None) == RFN.DEFAULT_PREFIX


def test_file_name_keeps_dotted_versions():
    assert RFN.file_name("shop", RFN.PENTEST_REPORT, "3", "html") == "shop-pentest-report-v3.html"
    assert RFN.file_name("shop", RFN.CAPACITY_REPORT, "2.1", "md") == "shop-capacity-report-v2.1.md"


def test_place_archives_older_versions_and_legacy_names(tmp_path):
    for name in ("shop-pentest-report-v1.md", "shop-pentest-report-v1.html", "laporan.md", "laporan.pdf",
                 "shop-pentest-slides-v1.html", "kapasitas-latency.svg", "shop-capacity-report-v1-latency.svg"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    md, html = RFN.place(tmp_path, "shop", RFN.PENTEST_REPORT, "2")
    assert (md.name, html.name) == ("shop-pentest-report-v2.md", "shop-pentest-report-v2.html")
    archived = sorted(p.name for p in (tmp_path / RFN.ARCHIVE_DIR).iterdir())
    assert archived == ["laporan.md", "shop-pentest-report-v1.html", "shop-pentest-report-v1.md"]
    assert (tmp_path / "laporan.pdf").exists()                          # exports made by people stay
    assert (tmp_path / "shop-pentest-slides-v1.html").exists()          # another document is untouched
    RFN.place(tmp_path, "shop", RFN.CAPACITY_REPORT, "2")
    assert (tmp_path / RFN.ARCHIVE_DIR / "kapasitas-latency.svg").exists()
    assert (tmp_path / RFN.ARCHIVE_DIR / "shop-capacity-report-v1-latency.svg").exists()


def test_place_keeps_the_assets_of_the_current_version(tmp_path):
    (tmp_path / "shop-capacity-report-v2-latency.svg").write_text("x", encoding="utf-8")
    RFN.place(tmp_path, "shop", RFN.CAPACITY_REPORT, "2")
    assert (tmp_path / "shop-capacity-report-v2-latency.svg").exists()


def test_record_current_and_retire(tmp_path):
    md, html = RFN.place(tmp_path, "shop", RFN.REMEDIATION_FORM, "4")
    md.write_text("x", encoding="utf-8")
    html.write_text("x", encoding="utf-8")
    assert RFN.current(tmp_path, RFN.REMEDIATION_FORM, "html") == html
    state = json.loads((tmp_path / RFN.VERSION_FILE).read_text(encoding="utf-8"))
    assert state["files"][RFN.REMEDIATION_FORM] == [md.name, html.name]
    RFN.retire(tmp_path, RFN.REMEDIATION_FORM)
    assert RFN.current(tmp_path, RFN.REMEDIATION_FORM) is None
    assert (tmp_path / RFN.ARCHIVE_DIR / html.name).exists()


def test_version_file_of_earlier_releases_is_migrated(tmp_path):
    (tmp_path / RFN.LEGACY_VERSION_FILE).write_text('{"pentest": {"version": 7, "digest": "x"}}', encoding="utf-8")
    RFN.migrate_version_file(tmp_path)
    assert not (tmp_path / RFN.LEGACY_VERSION_FILE).exists()
    assert json.loads((tmp_path / RFN.VERSION_FILE).read_text(encoding="utf-8"))["pentest"]["version"] == 7
