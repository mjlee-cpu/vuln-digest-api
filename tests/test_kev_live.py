import pytest

from app.cleaner import clean_kev_catalog
from app.collector import fetch_catalog

pytestmark = pytest.mark.external

def test_live_catalog_has_expected_shape():
    raw = fetch_catalog()
    assert raw["count"] == len(raw["vulnerabilities"])
    items, skipped = clean_kev_catalog(raw)
    assert len(items) > 1000
    assert skipped / raw["count"] < 0.05