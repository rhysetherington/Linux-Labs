import dwm.tor as tor_mod
from dwm.config import Config


def test_wait_for_tor_retries_until_ready(monkeypatch):
    # Fail twice, then succeed — wait_for_tor should keep polling.
    calls = {"n": 0}

    def fake_check(session, timeout=30.0):
        calls["n"] += 1
        if calls["n"] < 3:
            return False, "tor check failed: connection refused"
        return True, "exit_ip=1.2.3.4 is_tor=True"

    monkeypatch.setattr(tor_mod, "check_tor", fake_check)
    config = Config(tor_bootstrap_timeout=5, tor_bootstrap_interval=0)

    ok, detail = tor_mod.wait_for_tor(session=None, config=config)
    assert ok is True
    assert "is_tor=True" in detail
    assert calls["n"] == 3


def test_wait_for_tor_gives_up_after_timeout(monkeypatch):
    def always_fail(session, timeout=30.0):
        return False, "tor check failed: connection refused"

    monkeypatch.setattr(tor_mod, "check_tor", always_fail)
    # Zero timeout: one attempt, then the deadline has passed.
    config = Config(tor_bootstrap_timeout=0, tor_bootstrap_interval=0)

    ok, detail = tor_mod.wait_for_tor(session=None, config=config)
    assert ok is False
    assert "failed" in detail
