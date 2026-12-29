"""Cross-family contract checks; never call Active Directory."""

import importlib

import pytest

from saltext.ad import engine

EXPECTED = {
    "ADReplicationSite",
    "ADDomain",
    "ADDomainController",
    "ADReadOnlyDomainControllerAccount",
    "ADReplicationSubnet",
    "ADGroup",
    "ADServicePrincipalName",
    "ADKDSKey",
    "ADComputer",
    "ADDomainTrust",
    "ADObjectEnabledState",
    "ADUser",
    "ADFineGrainedPasswordPolicy",
    "ADDomainFunctionalLevel",
    "ADOrganizationalUnit",
    "ADForestFunctionalLevel",
    "ADDomainDefaultPasswordPolicy",
    "ADObjectPermissionEntry",
    "ADDomainControllerProperties",
    "WaitForADDomain",
    "ADForestProperties",
    "ADReplicationSiteLink",
    "ADOptionalFeature",
    "ADManagedServiceAccount",
}
SLUGS = sorted(
    p.stem
    for p in (engine.ROOT / "resources").glob("*.py")
    if not p.name.startswith("_")
)


def test_manifest():
    assert len(SLUGS) == len(EXPECTED)
    assert {
        importlib.import_module("saltext.ad.resources." + slug).RESOURCE
        for slug in SLUGS
    } == EXPECTED


@pytest.mark.parametrize("slug", SLUGS)
def test_contract(slug, monkeypatch):
    spec = importlib.import_module("saltext.ad.resources." + slug)
    mod = importlib.import_module("saltext.ad.modules.ad_" + slug)
    state = importlib.import_module("saltext.ad.states.ad_" + slug)
    assert (engine.ROOT / "resources" / (slug + ".ps1")).is_file()
    assert hasattr(state, "absent") is spec.ABSENT
    engine.validate(spec, spec.EXAMPLE, "present")
    delta = {"ensure": {"old": "absent", "new": "present"}}
    calls = []

    def fake(resource, request):
        calls.append((resource, request["apply"]))
        return {"current": None, "changes": delta if len(calls) < 4 else {}}

    monkeypatch.setattr(engine, "invoke", fake)
    monkeypatch.setattr(
        mod,
        "__salt__",
        {
            "pillar.get": lambda path, _: (
                {"username": "demo", "password": "synthetic"}
                if any(
                    k.endswith("credential") and v == path
                    for k, v in spec.EXAMPLE.items()
                )
                else "synthetic"
            )
        },
        raising=False,
    )
    monkeypatch.setattr(
        state, "__salt__", {"ad_" + slug + ".ensure": mod.ensure}, raising=False
    )
    monkeypatch.setattr(state, "__opts__", {"test": True}, raising=False)
    for test, result, changes in [
        (True, None, delta),
        (False, True, delta),
        (False, True, {}),
    ]:
        state.__opts__["test"] = test
        ret = state.present("separate label", spec.EXAMPLE)
        assert ret["result"] is result and ret["changes"] == changes, ret
    assert calls == [(slug, apply) for apply in [False, False, True, False, False]]
