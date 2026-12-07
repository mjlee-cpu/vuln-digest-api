"""테스트에서 같이 쓰는 고정 샘플 데이터. (KEV 데이터의 실제 구조를 따라 만든 것)"""
from app.cleaner import clean_kev_entry

ZYXEL = {
    "cveID": "CVE-2020-29583",
    "vendorProject": "Zyxel",
    "product": "Multiple Products",
    "vulnerabilityName": "Zyxel Multiple Products Use of Hard-Coded Credentials Vulnerability",
    "dateAdded": "2021-11-03",
    "shortDescription": "Zyxel firewalls contain a use of hard-coded credentials vulnerability.",
    "requiredAction": "Apply updates per vendor instructions.",
    "dueDate": "2022-05-03",
    "knownRansomwareCampaignUse": "Unknown",
    "forensicTriage": "No",
    "notes": "https://nvd.nist.gov/vuln/detail/CVE-2020-29583",
    "cwes": ["CWE-522"],
}

APPLE_NOTES = (
    "https://support.apple.com/en-us/120896 ; "
    "https://support.apple.com/en-us/120898 ; "
    "BOD 26-04: https://www.cisa.gov/news-events/directives"
)

# --- 아래는 EPSS, NVD, RSS 응답의 구조를 따라 만든 테스트용 값 (실제 값이 아님) ---

EPSS_PAGE = {
    "status": "OK",
    "data": [
        {"cve": "CVE-2020-29583", "epss": "0.900490000", "percentile": "0.997940000", "date": "2026-12-03"},
        {"cve": "잘못된 값", "epss": "0.1", "percentile": "0.1", "date": "2026-12-03"},
    ],
}


def nvd_cve(cve_id="CVE-2020-29583", metrics=None):
    if metrics is None:
        metrics = {
            "cvssMetricV31": [
                {
                    "source": "other",
                    "type": "Secondary",
                    "cvssData": {"version": "3.1", "baseScore": 5.0, "baseSeverity": "MEDIUM"},
                },
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                },
            ]
        }
    return {
        "cve": {
            "id": cve_id,
            "published": "2020-12-22T10:15:00.000",
            "lastModified": "2025-10-24T14:33:00.000",
            "metrics": metrics,
        }
    }


RSS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Attackers exploit CVE-2026-0001 in the wild</title>
    <link>https://example.com/news/1</link>
    <pubDate>Thu, 03 Dec 2026 20:08:48 -0500</pubDate>
    <description>&lt;p&gt;Details about &lt;b&gt;CVE-2026-0001&lt;/b&gt; and cve-2026-0002.&amp;nbsp;Patch now.&lt;/p&gt;</description>
  </item>
  <item>
    <title>Bad date</title>
    <link>https://example.com/news/2</link>
    <pubDate>not a date</pubDate>
  </item>
  <item>
    <title>Bad link</title>
    <link>javascript:alert(1)</link>
    <pubDate>Thu, 03 Dec 2026 20:08:48 -0500</pubDate>
  </item>
</channel></rss>"""


def make_item(cve_id, added_on, **overrides):
    raw = dict(ZYXEL, cveID=cve_id, dateAdded=added_on, **overrides)
    return clean_kev_entry(raw)