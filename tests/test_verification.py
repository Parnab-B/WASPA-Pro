from waspa.database import ScanDatabase
from waspa.models import ScanResult
from waspa.scope import in_same_origin


def test_in_same_origin_normalizes_default_ports():
    assert in_same_origin("http://localhost:80/a", "http://localhost/b") is True
    assert in_same_origin("https://localhost:443/a", "https://LOCALHOST./b") is True
    assert in_same_origin("http://localhost/a", "https://localhost/a") is False


def test_database_multi_url_save(tmp_path):
    db = ScanDatabase(str(tmp_path / "waspa.db"))
    db.save_many(
        "scan-1",
        [ScanResult(target="http://localhost/a"), ScanResult(target="http://localhost/b")],
    )
    assert len(db.get_many("scan-1")) == 2
