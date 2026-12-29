from types import SimpleNamespace

import pytest

from saltext.ad import engine as e

spec = SimpleNamespace(
    KEYS=("id",),
    FIELDS={"id": "str", "enabled": "bool", "password": "str"},
    SECRETS=("password",),
    ABSENT=True,
)
settings = {"id": "0001", "enabled": False, "password": "ad:key"}
delta = {"enabled": {"old": True, "new": False}}


def test_cycle(monkeypatch):
    seen = []

    def invoke(slug, payload):
        assert payload["settings"]["password"] == "secret-marker"
        seen.append(payload["apply"])
        return {"current": {"id": "0001"}, "changes": delta if len(seen) < 4 else {}}

    monkeypatch.setattr(e, "invoke", invoke)

    def call(test):
        return e.execute(
            "demo", spec, settings, "present", test, lambda path: "secret-marker"
        )

    assert call(True)["result"] is None
    assert call(False)["changes"] == delta
    assert call(False)["changes"] == {}
    assert seen == [False, False, True, False, False]
    assert settings["password"] == "ad:key"


@pytest.mark.parametrize(
    "bad", [{}, {"id": None}, {"id": "u", "enabled": 0}, {"id": "u", "extra": False}]
)
def test_invalid(bad):
    with pytest.raises(e.Invalid):
        e.execute("demo", spec, bad, "present", False, None)
