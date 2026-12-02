#!/usr/bin/env python3
"""Checks Ember's dependency rules (docs/dep-dag.toml) against `cargo metadata`.

Exit status 0 when every rule holds, 1 when one is broken. Needs Python 3.11 or newer.
"""

import json
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
INFINITYDB = "github.com/kevincaicedo/infinitydb"


def main() -> int:
    rules = tomllib.loads((ROOT / "docs" / "dep-dag.toml").read_text())
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    members = set(metadata["workspace_members"])
    packages = {p["id"]: p for p in metadata["packages"]}
    ember = {p["name"]: p for pid, p in packages.items() if pid in members}
    errors: list[str] = []

    # Every Ember crate has a row in both tables, and no row names a crate that is gone.
    for table in ("infinitydb", "ember"):
        for name in sorted(set(ember) - set(rules[table])):
            errors.append(f"{name}: no row in [{table}] of docs/dep-dag.toml")
        for name in sorted(set(rules[table]) - set(ember)):
            errors.append(f"[{table}] names {name}, which is not a workspace crate")

    for name, package in sorted(ember.items()):
        allowed_inf = set(rules["infinitydb"].get(name, []))
        allowed_ember = set(rules["ember"].get(name, []))
        for dep in package["dependencies"]:
            dep_name, kind = dep["name"], dep["kind"] or "normal"
            from_infinitydb = INFINITYDB in (dep.get("source") or "")
            if from_infinitydb:
                if rules["revision"] not in dep["source"]:
                    errors.append(f"{name} -> {dep_name}: not pinned to {rules['revision'][:12]}")
                if kind == "dev" and dep_name in rules["tests_only"]:
                    continue
                if dep_name not in allowed_inf:
                    errors.append(f"{name} -> {dep_name} ({kind}): not allowed by [infinitydb]")
            elif dep_name in ember:
                if kind != "dev" and dep_name not in allowed_ember:
                    errors.append(f"{name} -> {dep_name} ({kind}): not allowed by [ember]")
                # A planted bug must never be switched on by an ordinary dependency edge.
                if "canary" in dep.get("features", []):
                    errors.append(f"{name} -> {dep_name}: turns on the `canary` feature")
            elif kind != "dev" and dep_name not in rules["third_party"]:
                errors.append(f"{name} -> {dep_name} ({kind}): not on the [third_party] allowlist")
        if "canary" in package["features"].get("default", []):
            errors.append(f"{name}: `canary` is a default feature")

    # Nothing forbidden is reachable from a normal or build edge of any Ember crate.
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    reached: set[str] = set()
    stack = [pid for pid in members]
    while stack:
        pid = stack.pop()
        if pid in reached:
            continue
        reached.add(pid)
        for dep in nodes[pid]["deps"]:
            if any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
                stack.append(dep["pkg"])
    for pid in sorted(reached):
        if packages[pid]["name"] in rules["forbidden"]:
            errors.append(f"{packages[pid]['name']} is reachable outside tests")

    if errors:
        print("dependency rules broken:")
        for error in errors:
            print(f"  - {error}")
        return 1
    inf = sorted({packages[pid]["name"] for pid in reached if INFINITYDB in (packages[pid].get("source") or "")})
    third = sorted(
        {
            dep["name"]
            for package in ember.values()
            for dep in package["dependencies"]
            if dep["kind"] != "dev" and dep["name"] not in ember and INFINITYDB not in (dep.get("source") or "")
        }
    )
    print(f"dependency rules hold: {len(ember)} Ember crates")
    print(f"  InfinityDB crates in use: {', '.join(inf)}")
    print(f"  third-party crates in use: {', '.join(third) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
