"""Writes the one-line ISOLATE_TEXT / UNISOLATE_TEXT into collector/dashboard.html and signer/src/bin/console.rs from
isolate.ps1 / unisolate.ps1 (this folder). Run after editing either .ps1 file:  python sync-isolate-text.py
The Console shows its special isolate screen only when its copy matches the dashboard's exactly, so never edit the
constants by hand."""
import os

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
CR = chr(13)
LF = chr(10)


def one_line(name):
    lines = [l.strip() for l in open(os.path.join(here, name), encoding="utf-8") if l.strip() and not l.lstrip().startswith("#")]
    return " ".join(lines)


def literal(text):
    assert '"' not in text, "no double quotes allowed in the text"
    return '"' + text.replace("\\", "\\\\") + '"'


texts = {"ISOLATE_TEXT": one_line("isolate.ps1"), "UNISOLATE_TEXT": one_line("unisolate.ps1")}
targets = [
    (os.path.join(root, "collector", "dashboard.html"), "const {name} = ", ";"),
    (os.path.join(root, "signer", "src", "bin", "console.rs"), "const {name}: &str = ", ";"),
]
for path, head, tail in targets:
    # newline="" on both ends: the file keeps its own line endings
    src = open(path, encoding="utf-8", newline="").read().split(LF)
    for name, text in texts.items():
        prefix = head.format(name=name)
        hits = [i for i, l in enumerate(src) if l.startswith(prefix)]
        assert len(hits) == 1, f"{path}: expected exactly one {name}, found {len(hits)}"
        cr = CR if src[hits[0]].endswith(CR) else ""
        src[hits[0]] = prefix + literal(text) + tail + cr
    open(path, "w", encoding="utf-8", newline="").write(LF.join(src))
    print("updated", path)
for name, text in texts.items():
    print(name, len(text), "characters")
