"""Check every upstream declaration, without treating names as behavioral evidence."""

import argparse
from collections import Counter
import csv
import importlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "docs"
SOURCE = BASE / "dsc-schema.json"
REV = "aefea1eb339e7a33d93488a7609f3a33a31974fd"
COLS = "resource property target status evidence".split()
STATUS = ("implemented", "partial", "missing")
sys.path.insert(0, str(ROOT / "src"))


def extract(checkout):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(checkout), *args]).decode(
            "utf-8-sig"
        )

    files = git("ls-tree", "-r", "--name-only", REV, "source/DSCResources").splitlines()
    result = {}
    for path in sorted(p for p in files if p.endswith(".schema.mof")):
        text = git("show", REV + ":" + path)
        resource = re.search(r'FriendlyName\("(\w+)"\)', text)[1]
        if (
            resource in result
            or "class MSFT_" + resource + " : OMI_BaseResource" not in text
        ):
            raise ValueError(path)
        props = {}
        for num, line in enumerate(text.splitlines(), 1):
            if not line.strip().endswith(";") or line.strip() == "};":
                continue
            match = re.fullmatch(
                r"\s*\[(Key|Write|Required|Read),.*\]\s+(\w+)\s+(\w+)(\[\])?;\s*", line
            )
            if not match or match[3] in props:
                raise ValueError((path, num, line))
            props[match[3]] = {
                "line": num,
                "role": match[1],
                "type": match[2] + (match[4] or ""),
            }
        if len(props) != text.count(";") - 1:
            raise ValueError(path)
        result[resource] = props
    if len(result) != 24 or sum(map(len, result.values())) != 277:
        raise ValueError("Snapshot mismatch")
    return {"revision": REV, "resources": result}


def load(directory=BASE / "parity"):
    snap = json.loads(SOURCE.read_text(encoding="utf-8"))
    if snap["revision"] != REV:
        raise ValueError("Invalid revision")
    expected = {
        (res, field): meta
        for res, props in snap["resources"].items()
        for field, meta in props.items()
    }
    specs = {}
    for path in (ROOT / "src/saltext/ad/resources").glob("[!_]*.py"):
        spec = importlib.import_module("saltext.ad.resources." + path.stem)
        specs[spec.RESOURCE] = spec
    rows = {}
    for file in sorted(directory.glob("*.tsv")):
        with file.open(encoding="utf-8-sig", newline="") as fp:
            reader = csv.DictReader(fp, delimiter="\t", quoting=csv.QUOTE_NONE)
            if reader.fieldnames != COLS:
                raise ValueError(file)
            for row in reader:
                key = row["resource"], row["property"]
                if key in rows:
                    raise ValueError(f"Duplicate {key}")
                if (
                    key not in expected
                    or None in row
                    or not all(v and v.strip() for v in row.values())
                    or row["status"] not in STATUS
                ):
                    raise ValueError((key, row))
                meta = expected[key]
                target = row["target"]
                if (
                    row["status"] == "implemented"
                    and meta["role"] != "Read"
                    and target not in {*specs[key[0]].FIELDS, "ensure"}
                ):
                    raise ValueError(f"No managed field {key}: {target}")
                rows[key] = {**row, **meta}
    if expected.keys() != rows.keys():
        raise ValueError(f"Missing {sorted(expected.keys() - rows.keys())}")
    return rows


def report(rows):
    lines = [
        "# Поведение относительно ActiveDirectoryDsc",
        "",
        f"Исходный код: [ActiveDirectoryDsc](https://github.com/dsccommunity/ActiveDirectoryDsc/tree/{REV}).",
        "",
        "Статусы относятся к реализации, а не к приёмке на контроллере домена. `implemented` — поведение отражено в коде; `partial` — есть различие или ограничение; `missing` — нет реализации. Количество полей не является процентом функционального паритета. Подробные основания — в [таблицах по семействам](parity/).",
        "",
        "| Ресурс | Реализовано | Частично | Нет |",
        "|---|---:|---:|---:|",
    ]
    for resource in sorted({k[0] for k in rows}):
        counts = Counter(
            row["status"] for key, row in rows.items() if key[0] == resource
        )
        lines.append(
            "|" + resource + "|" + "|".join(str(counts[k]) for k in STATUS) + "|"
        )
    lines += ["", "## Расхождения", ""]
    for (resource, prop), row in sorted(rows.items()):
        if row["status"] == "implemented":
            continue
        file = f"MSFT_{resource}/MSFT_{resource}.schema.mof"
        link = f"https://github.com/dsccommunity/ActiveDirectoryDsc/blob/{REV}/source/DSCResources/{file}#L{row['line']}"
        lines.append(
            f"- [{resource}.{prop}]({link}) → `{row['target']}`: {row['evidence']}"
        )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--snapshot",
        type=Path,
        help="Recreate the pinned schema from local git objects",
    )
    args = parser.parse_args()
    if args.snapshot:
        snapshot = extract(args.snapshot)
        SOURCE.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        print(len(snapshot["resources"]), sum(map(len, snapshot["resources"].values())))
    else:
        rows = load()
        (BASE / "parity.md").write_text(report(rows), encoding="utf-8")
        print(len(rows), Counter(r["status"] for r in rows.values()))
