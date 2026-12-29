"""DSC-style comparison is distinct from an execution preview."""

import importlib
from unittest.mock import patch
import pytest
from saltext.ad import engine


@pytest.mark.parametrize("path", sorted((engine.ROOT / "resources").glob("[!_]*.py")))
def test_compare(path):
    spec = importlib.import_module("saltext.ad.resources." + path.stem)
    mod = importlib.import_module("saltext.ad.modules.ad_" + path.stem)

    def lookup(key, default):
        return (
            {"username": "fixture", "password": "synthetic"}
            if any(
                k.endswith("credential") and v == key for k, v in spec.EXAMPLE.items()
            )
            else "synthetic"
        )

    with (
        patch.object(mod, "__salt__", {"pillar.get": lookup}, create=True),
        patch.object(engine, "invoke") as provider,
    ):
        provider.return_value = {
            "current": None,
            "changes": {"ensure": {"old": "absent", "new": "present"}},
        }
        assert mod.test(spec.EXAMPLE) is False
        provider.return_value = {"current": {}, "changes": {}}
        assert mod.test(spec.EXAMPLE) is True
        assert provider.call_count == 2
        for call in provider.call_args_list:
            assert call.args[1]["apply"] is False
            assert call.args[1]["ensure"] == "present"
