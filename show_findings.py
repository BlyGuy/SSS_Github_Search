import argparse
import csv
import json
import sys

import utils.database as udb

ORDER_COLUMNS = {
    "pushed": "repo_pushed_at",
    "updated": "updated_at",
    "stars": "stars_count"
}

QUERY = """
    SELECT id, project_name, file_github_url, downloaded_file_name,
           stars_count, updated_at, {}, semgrep_out
    FROM progress
    WHERE semgrep_out IS NOT NULL
      AND semgrep_out NOT IN ('', '[]')
      AND stars_count >= %s
    ORDER BY {} {}
"""


def main(args):
    conn = udb.db
    c = conn.cursor(dictionary=True)

    # Does the optional repo_pushed_at column exist?
    c.execute("SHOW COLUMNS FROM progress LIKE 'repo_pushed_at'")
    has_pushed = c.fetchone() is not None

    if args.sort == "pushed" and not has_pushed:
        print("No repo_pushed_at column. Add it first (ALTER TABLE progress ADD COLUMN repo_pushed_at DATETIME NULL).")
        return

    order_col = ORDER_COLUMNS.get(args.sort, "updated_at")
    print(f"Sorting using {order_col}")

    direction = "ASC" if args.asc else "DESC"
    pushed_col = "repo_pushed_at" if has_pushed else "NULL AS repo_pushed_at"

    query = QUERY.format(pushed_col, order_col, direction)
    params = [args.min_stars]

    if args.limit:
        query += " LIMIT %s"
        params.append(args.limit)

    c.execute(query, params)
    rows = c.fetchall()
    c.close()

    csv_writer = None
    if args.csv:
        print(f"Opening {args.csv}")
        f = open(args.csv, "w", newline="")

        csv_writer = csv.writer(f)
        csv_writer.writerow([
            "id", "project",
            "file_url", "stars",
            "pushed_at", "rule",
            "line", "message"
        ])

    for row in rows:
        try:
            findings = json.loads(row["semgrep_out"])
        except (TypeError, ValueError):
            findings = []

        print("=" * 80)
        print(f"[{row['id']}] https://github.com/{row['project_name']}  ({row['stars_count']} stars)")
        print(f"File:   {row['file_github_url']}")
        print(f"Local:  {row['downloaded_file_name']}")
        print(f"Pushed: {row['repo_pushed_at']}   Scanned: {row['updated_at']}")

        for fd in findings:
            rule = fd.get("check_id", "?").split(".")[-1]
            line = fd.get("start", {}).get("line", "?")
            msg  = fd.get("extra", {}).get("message", "").strip().replace("\n", " ")

            print(f"  - line {line}: {rule}")
            print(f"    {msg[:200]}")

            if csv_writer:
                csv_writer.writerow([row["id"], row["project_name"], row["file_github_url"],
                                     row["stars_count"], row["repo_pushed_at"], rule, line, msg])

    print("=" * 80)
    print(f"{len(rows)} projects with findings")

    if csv_writer:
        f.close()
        print(f"Finished writing to {args.csv}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sort", choices=["pushed", "updated", "stars"], default="updated", help="sort results on 'stars' count, 'pushed' time or 'updated' time ")
    parser.add_argument("--asc", action="store_true", help="oldest/lowest first")
    parser.add_argument("--min-stars", type=int, default=0, help="show results with at least this amount of stars")
    parser.add_argument("--limit", type=int, default=0, help="limits maximum amount of entries shown; 0 = no limit")
    parser.add_argument("--csv", metavar="FILE", help="write one row per entry to a CSV file")
    args = parser.parse_args()
    main(args)

