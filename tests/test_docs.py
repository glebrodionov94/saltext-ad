from pathlib import Path
import importlib
import re
import yaml
from saltext.ad import engine


def test_examples():
    seen = set()
    for path in (Path(__file__).resolve().parents[1] / "docs").glob("*.md"):
        for block in re.findall(
            r"```(?:yaml|sls)\n(.*?)```", path.read_text(encoding="utf-8"), re.S
        ):
            for decl in yaml.safe_load(block).values():
                for key, args in decl.items():
                    if not key.startswith("ad_"):
                        continue
                    slug, op = key[3:].split(".")
                    spec = importlib.import_module("saltext.ad.resources." + slug)
                    engine.validate(
                        spec,
                        next(arg["settings"] for arg in args if "settings" in arg),
                        op,
                    )
                    seen.add(slug)
    assert len(seen) == 24, {
        p.stem for p in (engine.ROOT / "resources").glob("[!_]*.py")
    } - seen
