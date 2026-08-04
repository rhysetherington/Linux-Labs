import os

from dwm.engine import ephemeral_workspace, _search_terms
from dwm.models import Target


def test_ephemeral_workspace_is_wiped():
    captured = {}
    with ephemeral_workspace() as path:
        captured["path"] = path
        assert os.path.isdir(path)
        with open(os.path.join(path, "scratch.txt"), "w") as fh:
            fh.write("intermediate crawl data")
    # Nothing survives the run.
    assert not os.path.exists(captured["path"])


def test_search_terms_dedup_and_order():
    target = Target(
        client="Acme", domains=["acme.com", "ACME.com"], keywords=["acme", "leak"]
    ).normalized()
    terms = _search_terms(target)
    # Case-insensitive de-dup; client first.
    assert terms[0] == "Acme"
    assert terms.count("acme.com") == 1
    assert "leak" in terms
