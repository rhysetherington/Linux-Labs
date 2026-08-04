from dwm.config import Config
from dwm.sources.ahmia import AhmiaSource

SAMPLE = """
<html><body>
<ol>
  <li class="result">
    <h4><a href="/search/redirect?redirect_url=http%3A%2F%2Fabcdefghij234567.onion%2Fleaks">Acme leak dump</a></h4>
  </li>
  <li class="result">
    <h4><a href="http://zzzzyyyyxxxx2345.onion/forum">Direct onion link</a></h4>
  </li>
  <li class="result">
    <h4><a href="/search/redirect?redirect_url=http%3A%2F%2Fbadchild2345678901.onion%2F">preteen content</a></h4>
  </li>
</ol>
</body></html>
"""


def test_ahmia_extracts_onions_and_drops_abuse():
    source = AhmiaSource(Config())
    results = source.parse(SAMPLE, limit=10)
    hosts = {r.url for r in results}

    assert any("abcdefghij234567.onion" in u for u in hosts)
    assert any("zzzzyyyyxxxx2345.onion" in u for u in hosts)
    # The abuse-flagged result must be filtered out.
    assert not any("badchild" in u for u in hosts)


def test_ahmia_respects_limit():
    source = AhmiaSource(Config())
    results = source.parse(SAMPLE, limit=1)
    assert len(results) == 1
