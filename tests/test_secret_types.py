import pytest
from saltext.ad import engine
from saltext.ad.resources import user


@pytest.mark.parametrize(
    "key,value",
    [
        ("credential", "marker"),
        ("password", {"username": "demo", "password": "marker"}),
    ],
)
def test_wrong_secret(monkeypatch, key, value):
    monkeypatch.setattr(
        engine, "invoke", lambda *_: pytest.fail("must not launch PowerShell")
    )
    with pytest.raises(engine.Invalid):
        engine.execute(
            "user",
            user,
            {"user_name": "alice", "domain_name": "example.test", key: "ad:key"},
            "present",
            False,
            lambda _: value,
        )
