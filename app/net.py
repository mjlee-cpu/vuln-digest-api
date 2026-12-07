"""HTTP 호출 한 곳에 모아 둔 모듈. 수집 모듈들이 같이 쓴다."""

import json
import urllib.request

USER_AGENT = "vuln-digest-api"


def get_text(url, timeout=30):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")


def get_json(url, timeout=30):
    return json.loads(get_text(url, timeout))
