import json, sys, pathlib

d = pathlib.Path(sys.argv[1])

def load(name):
    try:
        return json.loads((d / name).read_text())
    except (OSError, ValueError):
        sys.exit(f"звіт {name} відсутній або пошкоджений")

b, s, pa, sb, gl = (load(n) for n in ("bandit.json", "semgrep.json", "pip-audit.json", "sbom.json", "gitleaks.json"))
own = sum(1 for r in s["results"] if "audit.rules" in r["check_id"])
deps = [x for x in pa.get("dependencies", []) if x.get("vulns")]
print((d / "versions.txt").read_text().strip())
print("bandit   :", len(b["results"]))
print("semgrep  :", len(s["results"]), f"(реєстр {len(s['results']) - own}, власні {own}, помилок {len(s['errors'])})")
print("pip-audit:", sum(len(x["vulns"]) for x in deps), f"у {len(deps)} пакетах")
print("sbom     :", len(sb.get("components", [])))
print("gitleaks :", len(gl))
