from types import SimpleNamespace

import pytest

from saltext.ad import adapter, engine

SPEC = SimpleNamespace(
    KEYS=("id",),
    FIELDS={"id": "str", "credential": "str"},
    ABSENT=False,
    SECRETS=("credential",),
)
DELTA = {"field": {"old": 1, "new": 2}}


@pytest.mark.parametrize(
    "bad",
    [
        {"current": None, "changes": DELTA, "error": "refused"},
        {"current": None, "changes": {"field": {}}},
        {"changes": DELTA},
        {"current": None, "changes": DELTA, "reboot_required": True},
    ],
)
def test_invalid_plan_never_submitted(monkeypatch, bad):
    calls = []

    def invoke(slug, payload):
        calls.append(payload["apply"])
        return bad

    monkeypatch.setattr(engine, "invoke", invoke)
    with pytest.raises(engine.Failure):
        engine.execute("demo", SPEC, {"id": "01"}, "present", False, None)
    assert calls == [False]


@pytest.mark.parametrize("stage", [2, 3, 4])
def test_no_replay(monkeypatch, stage):
    calls = []

    def invoke(slug, payload):
        calls.append(payload["apply"])
        if len(calls) == stage:
            raise engine.Failure("refused")
        return {"current": {}, "changes": DELTA}

    monkeypatch.setattr(engine, "invoke", invoke)
    with pytest.raises(engine.Failure):
        engine.execute("demo", SPEC, {"id": "01"}, "present", False, None)
    assert calls == [False, True, False][:stage]


@pytest.mark.parametrize("field", ["error", "Error", "write-error", "write_error"])
def test_reject_contradictions(field):
    def ensure(**kwargs):
        return {"result": True, "changes": DELTA, field: "marker"}

    ret = adapter.state(
        {"ad_demo.ensure": ensure}, False, "demo", "label", {}, "present"
    )
    assert ret["result"] is False and ret["changes"] == {} and "marker" not in str(ret)
