from __future__ import annotations

from bs4 import BeautifulSoup

FINGERPRINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("nginx", ("nginx",)),
    ("apache", ("apache",)),
    ("cloudflare", ("cloudflare",)),
    ("iis", ("microsoft-iis",)),
    ("express", ("express",)),
    ("django", ("django",)),
)


def identify_technologies(headers: dict[str, str], html: str) -> list[str]:
    blob = "\n".join([*headers.values(), html]).lower()
    findings: set[str] = set()
    for technology, markers in FINGERPRINTS:
        if any(marker in blob for marker in markers):
            findings.add(technology)

    soup = BeautifulSoup(html, "html.parser")
    generator = soup.find("meta", attrs={"name": "generator"})
    if generator is not None:
        content = str(generator.get("content", "")).lower()
        for technology, markers in FINGERPRINTS:
            if any(marker in content for marker in markers):
                findings.add(technology)
    return sorted(findings)
