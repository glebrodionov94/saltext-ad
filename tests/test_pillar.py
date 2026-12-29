import pytest
from saltext.ad import adapter, engine


def test_pillar_versions():
    def masked(key, default, unmask=None):
        return "fixture" if unmask else "**********"

    def legacy(key, default):
        return "fixture"

    for get in (masked, legacy):
        assert adapter._secret(get, "ad:key") == "fixture"


@pytest.mark.parametrize(
    "value", ["**********", {"username": "u", "password": "**********"}]
)
def test_mask_fails_closed(value):
    with pytest.raises(engine.Invalid):
        adapter._secret(lambda key, default: value, "ad:key")
