"""A reboot request must never be treated as a completed change."""

from types import SimpleNamespace
from unittest.mock import patch
import pytest
from saltext.ad import engine, adapter


def test_pending_restart():
    spec = SimpleNamespace(KEYS=("id",), FIELDS={"id": "str"}, ABSENT=False)
    plan = {"current": None, "changes": {"ensure": {"old": "absent", "new": "present"}}}
    for request in [False, True]:
        reply = {**plan, "reboot_required": True, "reboot_requested": request}
        with patch.object(engine, "invoke", side_effect=[plan, reply]) as invoke:
            pending = engine.execute(
                "domain", spec, {"id": "one"}, "present", False, None
            )
            assert invoke.call_count == 2
            assert pending == {
                "result": False,
                "changes": {},
                "reboot_required": True,
                "reboot_requested": request,
            }
            salt = {"ad_domain.ensure": lambda **kwargs: pending}
            ret = adapter.state(
                salt, False, "domain", "label", {"id": "one"}, "present"
            )
            assert (
                ret["result"] is False
                and ret["reboot_required"] is True
                and ret["reboot_requested"] is request
            )
            assert ret["changes"] == {}
            assert "reboot_required" not in adapter.state(
                salt, True, "domain", "label", {}, "present"
            )


@pytest.mark.parametrize(
    "bad",
    [{"reboot_requested": True}, {"reboot_required": True, "reboot_requested": 1}],
)
def test_invalid_reboot(bad):
    with pytest.raises(engine.Failure):
        engine._check({"current": {}, "changes": {}, **bad})
