import pytest
from saltext.ad import engine
from saltext.ad.modules import ad_user


def test_read_only(monkeypatch):
    seen = []
    monkeypatch.setattr(ad_user, "__salt__", {}, raising=False)

    def invoke(slug, payload):
        seen.append((slug, payload))
        return {"current": {"source": "domain_default"}, "changes": {}}

    monkeypatch.setattr(engine, "invoke", invoke)
    settings = {"user_name": "ada", "domain_name": "example.test"}
    assert ad_user.resultant_password_policy(settings) == {"source": "domain_default"}
    assert seen == [
        (
            "_resultant_password_policy",
            dict(settings=settings, ensure="get", apply=False),
        )
    ]


@pytest.mark.parametrize(
    "extra", [{"password": "ad:path"}, {"enabled": True}, {"user_name": "a*"}]
)
def test_rejects_non_selectors(extra):
    from saltext.ad.resources import _resultant_password_policy as spec

    with pytest.raises(engine.Invalid):
        engine.validate(
            spec, {"user_name": "ada", "domain_name": "example.test", **extra}, "get"
        )
