# /// script
# requires-python = ">=3.10"
# dependencies = ["segno"]
# ///
"""Збирає сайт GitHub Pages у docs/: ядро, інтерфейс, демо-заняття, перегляд як на телефоні, QR-код.

docs/index.html пишеться вручну; цей скрипт оновлює лише скопійовані частини.
Запуск: uv run scripts/build_docs.py [--base https://<user>.github.io/<repo>/]
"""
import argparse
import shutil
from pathlib import Path

import segno

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def copy_dir(src: Path, dst: Path, pattern: str) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for f in sorted(src.glob(pattern)):
        shutil.copy2(f, dst / f.name)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="https://vharitonsky.github.io/network-term/")
    base = ap.parse_args().base.rstrip("/") + "/"

    copy_dir(ROOT / "engine", DOCS / "engine", "*.js")
    shutil.copy2(ROOT / "engine" / "schema.json", DOCS / "engine" / "schema.json")
    copy_dir(ROOT / "ui", DOCS / "ui", "*.*")

    demo = DOCS / "demo"
    if demo.exists():
        shutil.rmtree(demo)
    (demo / "t" / "demo").mkdir(parents=True)
    page = (ROOT / "lesson" / "site" / "index.html").read_text(encoding="utf-8")
    page = page.replace("../../ui/", "../ui/")
    assert "../../" not in page, "лишився шлях на два рівні вгору"
    (demo / "index.html").write_text(page, encoding="utf-8")
    shutil.copy2(ROOT / "lesson" / "site" / "t" / "demo" / "scenario.json", demo / "t" / "demo" / "scenario.json")

    phone = (ROOT / "dev" / "phone.html").read_text(encoding="utf-8")
    phone = phone.replace("../lesson/site/index.html?id=demo", "demo/?id=demo")
    phone = phone.replace("<!-- Лише для розробника: ті самі сторінки заняття в рамках розміру телефонів. -->",
                          '<!-- Демо в рамках розміру телефонів. -->\n<p style="flex-basis:100%;text-align:center;margin:0"><a href="./" style="color:#79c0ff">← до опису</a></p>')
    (DOCS / "phone.html").write_text(phone, encoding="utf-8")

    segno.make(base + "demo/?id=demo", error="m").save(DOCS / "qr-demo.svg", scale=6, border=2, dark="#0f1419", light="#ffffff")
    (DOCS / ".nojekyll").write_text("", encoding="utf-8")
    print(f"docs/: зібрано, демо {base}demo/?id=demo")


if __name__ == "__main__":
    main()
