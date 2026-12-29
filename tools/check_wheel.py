"""Run outside src, with Salt and the built distribution on sys.path. No AD calls."""

from pathlib import Path
import importlib
from importlib.metadata import distribution
import tempfile
import salt.loader
import salt.version
from saltext.ad import engine


def check():
    wheel = distribution("saltext-ad")
    assert Path(wheel.locate_file("saltext/ad")).resolve() == engine.ROOT
    expected = {"modules": set(), "states": set()}
    specs = list((engine.ROOT / "resources").glob("[!_]*.py"))
    assert len(specs) == 24 and (engine.ROOT / "bridge.ps1").is_file()
    for path in specs:
        assert path.with_suffix(".ps1").is_file()
        spec = importlib.import_module("saltext.ad.resources." + path.stem)
        mod = "ad_" + path.stem
        expected["modules"].update((mod + ".get", mod + ".test", mod + ".ensure"))
        expected["states"].add(mod + ".present")
        if spec.ABSENT:
            expected["states"].add(mod + ".absent")
    expected["modules"].add("ad_user.resultant_password_policy")
    assert (engine.ROOT / "resources" / "_resultant_password_policy.ps1").is_file()
    with tempfile.TemporaryDirectory() as tmp:
        opts = {
            "extension_modules": tmp,
            "cachedir": tmp,
            "grains": {"kernel": "Windows"},
            "id": "offline-ad",
            "test": True,
        }
        credentials = set()

        def pillar(path, default):
            return (
                {"username": "fixture", "password": "synthetic"}
                if path in credentials
                else "synthetic"
            )

        functions = {"pillar.get": pillar}
        for folder, tag in [("modules", "module"), ("states", "states")]:
            paths = salt.loader._module_dirs(opts, folder, tag=tag)
            dirs = [p for p in paths if Path(p).resolve() == engine.ROOT / folder]
            assert dirs, paths
            loaded = salt.loader.LazyLoader(
                dirs, opts=opts, tag=tag, pack={"__salt__": functions}
            )
            names = set(loaded)
            assert names == expected[folder], names ^ expected[folder]
            print(salt.version.__version__, wheel.version, folder, len(names))
            if folder == "modules":
                functions = loaded
        from unittest.mock import patch

        delta = {"ensure": {"old": "absent", "new": "present"}}
        with patch.object(
            engine, "invoke", return_value={"current": None, "changes": delta}
        ) as provider:
            reply = loaded["ad_group.present"](
                "label", {"group_name": "TestGroup", "group_scope": "Global"}
            )
            assert reply["result"] is None and reply["changes"] == delta, reply
            assert (
                provider.call_count == 1
                and provider.call_args.args[1]["apply"] is False
            )
            for path in specs:
                spec = importlib.import_module("saltext.ad.resources." + path.stem)
                credentials.clear()
                credentials.update(
                    v for k, v in spec.EXAMPLE.items() if k.endswith("credential")
                )
                prefix = "ad_" + path.stem + "."
                provider.reset_mock()
                assert functions[prefix + "test"](spec.EXAMPLE) is False
                ret = loaded[prefix + "present"]("separate label", spec.EXAMPLE)
                assert ret["result"] is None and ret["changes"] == delta, (prefix, ret)
                assert provider.call_count == 2 and all(
                    c.args[1]["apply"] is False for c in provider.call_args_list
                )
            print(
                "Loaded comparisons and state previews with mocked provider:",
                len(specs),
            )


if __name__ == "__main__":
    check()
