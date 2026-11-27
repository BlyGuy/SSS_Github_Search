import argparse
import csv
import json
import sys

import utils.database as udb

p = argparse.ArgumentParser(description="List semgrep findings from the progress table")
p.add_argument("--sort", choices=["pushed", "updated", "stars"], default="updated",
               help="pushed = GitHub last push (needs repo_pushed_at column)")
p.add_argument("--asc", action="store_true", help="oldest/lowest first")
p.add_argument("--min-stars", type=int, default=0)
p.add_argument("--limit", type=int, default=0, help="0 = no limit")
p.add_argument("--csv", metavar="FILE", help="write one row per finding to a CSV file")
args = p.parse_args()

conn = udb.db
c = conn.cursor(dictionary=True)

# Does the optional repo_pushed_at column exist?
c.execute("SHOW COLUMNS FROM progress LIKE 'repo_pushed_at'")
has_pushed = c.fetchone() is not None
if args.sort == "pushed" and not has_pushed:
    sys.exit("No repo_pushed_at column. Add it first (ALTER TABLE progress ADD COLUMN repo_pushed_at DATETIME NULL).")

order_col = {"pushed": "repo_pushed_at", "updated": "updated_at", "stars": "stars_count"}[args.sort]
direction = "ASC" if args.asc else "DESC"
pushed_col = "repo_pushed_at" if has_pushed else "NULL AS repo_pushed_at"

sql = f"""
    SELECT id, project_name, file_github_url, downloaded_file_name,
           stars_count, updated_at, {pushed_col}, semgrep_out
    FROM progress
    WHERE semgrep_out IS NOT NULL
      AND semgrep_out NOT IN ('', '[]')
      AND stars_count >= %s
    ORDER BY {order_col} {direction}
"""
params = [args.min_stars]
if args.limit:
    sql += " LIMIT %s"
    params.append(args.limit)

c.execute(sql, params)
rows = c.fetchall()
c.close()

csv_writer = None
if args.csv:
    f = open(args.csv, "w", newline="", encoding="utf-8")
    csv_writer = csv.writer(f)
    csv_writer.writerow(["id", "project", "file_url", "stars", "pushed_at",
                         "rule", "line", "message"])

for r in rows:
    try:
        findings = json.loads(r["semgrep_out"])
    except (TypeError, ValueError):
        findings = []

    print("=" * 80)
    print(f"[{r['id']}] https://github.com/{r['project_name']}  ({r['stars_count']} stars)")
    print(f"File:    {r['file_github_url']}")
    print(f"Local:   {r['downloaded_file_name']}")
    print(f"Pushed:  {r['repo_pushed_at']}   Scanned: {r['updated_at']}")

    for fd in findings:
        rule = fd.get("check_id", "?").split(".")[-1]
        line = fd.get("start", {}).get("line", "?")
        msg = fd.get("extra", {}).get("message", "").strip().replace("\n", " ")
        print(f"  - line {line}: {rule}")
        print(f"    {msg[:200]}")
        if csv_writer:
            csv_writer.writerow([r["id"], r["project_name"], r["file_github_url"],
                                 r["stars_count"], r["repo_pushed_at"], rule, line, msg])

print("=" * 80)
print(f"{len(rows)} projects with findings")
if csv_writer:
    f.close()
    print(f"Wrote {args.csv}")
