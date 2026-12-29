import runpy
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_coverage_matrix():
    api = runpy.run_path(str(ROOT / "tools" / "parity.py"))
    rows = api["load"]()
    assert len(rows) == 277
    assert len({key[0] for key in rows}) == 24


def test_incomplete_or_repeated_row(tmp_path):
    api = runpy.run_path(str(ROOT / "tools" / "parity.py"))
    f = tmp_path / "sample.tsv"
    data = "resource\tproperty\ttarget\tstatus\tevidence\nADUser\tUserName\tuser_name\timplemented\tuser.ps1\n"
    f.write_text(data)
    with pytest.raises(ValueError, match="Missing"):
        api["load"](tmp_path)
    f.write_text(data + data.splitlines(True)[1])
    with pytest.raises(ValueError, match="Duplicate"):
        api["load"](tmp_path)
