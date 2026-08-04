from dwm.safety import (
    is_readable_content_type,
    is_disallowed_page,
    redact_snippet,
)


def test_only_text_content_is_readable():
    assert is_readable_content_type("text/html; charset=utf-8")
    assert is_readable_content_type("application/json")
    assert not is_readable_content_type("image/png")
    assert not is_readable_content_type("application/octet-stream")
    assert not is_readable_content_type("video/mp4")
    assert not is_readable_content_type(None)


def test_abuse_pages_are_dropped():
    assert is_disallowed_page("http://x.onion/preteen-forum", "")
    assert is_disallowed_page("http://x.onion/", "Child abuse market")
    assert not is_disallowed_page("http://x.onion/acme-corp-leak", "Acme Corp data")


def test_redaction_collapses_binary_and_truncates():
    blob = "A" * 200
    out = redact_snippet(f"before {blob} after")
    assert "[…]" in out
    assert "A" * 200 not in out

    long = "word " * 100
    assert len(redact_snippet(long, max_len=50)) <= 51
