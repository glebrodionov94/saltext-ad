import os
import shutil

import pytest

from saltext.ad import engine


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell")
def test_bridge(tmp_path, monkeypatch):
    shutil.copy(engine.ROOT / "bridge.ps1", tmp_path)
    (tmp_path / "resources").mkdir()
    script = tmp_path / "resources" / "fake.ps1"
    script.write_text("""
    $cred = Credential $s.credential
    if ($cred.UserName -ne 'demo' -or !(Has 'enabled') -or $apply -or $s.enabled) { throw 'bad' }
    @{current=@{id=$s.id; values=$s.values};changes=@{}}
    """)
    monkeypatch.setattr(engine, "ROOT", tmp_path)
    payload = dict(
        settings=dict(
            id="Тест ' ; $x",
            enabled=False,
            values=["001"],
            credential=dict(username="demo", password="marker"),
        ),
        ensure="get",
        apply=False,
    )
    assert engine.invoke("fake", payload)["current"] == {
        "id": payload["settings"]["id"],
        "values": ["001"],
    }
    script.write_text("throw $s.credential.password")
    with pytest.raises(engine.Failure) as err:
        engine.invoke("fake", payload)
    assert "marker" not in str(err.value)
