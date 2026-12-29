import pytest

from saltext.ad import adapter


@pytest.mark.parametrize(
    "test,result,changes,expected",
    [
        (True, None, True, None),
        (False, True, True, True),
        (True, True, False, True),
        (False, None, True, False),
        (True, True, True, False),
        (False, True, False, True),
    ],
)
def test_state(test, result, changes, expected):
    delta = {"field": {"old": 1, "new": 2}} if changes else {}

    def ensure(**kwargs):
        assert kwargs == dict(settings={"id": "001"}, ensure="present", test=test)
        return dict(result=result, changes=delta)

    ret = adapter.state(
        {"ad_demo.ensure": ensure}, test, "demo", "label", {"id": "001"}, "present"
    )
    assert ret["name"] == "label" and ret["result"] is expected
    assert ret["changes"] == (delta if expected is not False else {})
